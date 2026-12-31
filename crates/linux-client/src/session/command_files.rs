//! The job's command files. A step sets later steps' environment
//! through the file `GITHUB_ENV` names, puts
//! folders in front of their `PATH` through `GITHUB_PATH`, gives outputs
//! through `GITHUB_OUTPUT` and writes its summary to `GITHUB_STEP_SUMMARY`
//! (GitHub's workflow commands page). It declares workflow artifacts through
//! `GITHUB_ARTIFACTS`, a fresh file for each step (that page and GitHub's
//! variables reference). A session gets private files in their
//! place, and a private folder for `RUNNER_TEMP`. Once the command has
//! ended, what it wrote is forwarded to the real files and named on
//! standard error, so that no script in the session changes a later step
//! unseen.
//!
//! GitHub documents two forms for the environment and outputs, `NAME=VALUE`
//! on one line, and `NAME<<DELIMITER`, the value's lines, then the
//! delimiter alone on a line; and a folder on each line for `PATH`.
//! What its runner does with anything else is not stated on the page
//! opened (unverified). So the reading here is strict, and forwards an
//! entry only in the form it reads it, line for line:
//!
//! - from the first line in neither form, nothing more of that file is
//!   forwarded, since what follows could be read as other entries;
//! - a carriage return or a NUL anywhere stops it the same way, since a
//!   reader that ends a line at a carriage return would read other entries
//!   than this one does (inference);
//! - a name must be printable ASCII with no space;
//! - an entry for one of the loader's variables that load other code,
//!   `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` (`ld.so(8)`), for one Node,
//!   OpenSSL, glibc or bash loads code by (`loads_code`), or for one of the
//!   variables an environment variable located as a credential (R-032,
//!   `environment::LOCATED_CREDENTIALS`), is not forwarded; in observe mode the
//!   step does not fail for it;
//! - a private file over `LIMIT`, or of more than `MAX_LINES` lines, is not
//!   forwarded at all.
//!
//! `GITHUB_ARTIFACTS` takes one declaration a line: a file's path, absolute
//! or relative to `GITHUB_WORKSPACE`, or an OCI reference, either with an
//! optional prefix; blank lines and lines that start with `#` are ignored,
//! and the file is capped at 1 MiB (the same two pages). No declaration spans
//! lines, so a line here is judged on its own:
//!
//! - a line holding a control character, the carriage return and the NUL
//!   among them, is not forwarded, since a reader that ends a line
//!   elsewhere would read other declarations than this one does
//!   (inference); the lines around it still are;
//! - blank lines and comments are left out;
//! - every other line is forwarded as written, a relative path too, which
//!   the runner resolves, but for a file in a folder closed to sessions, or
//!   one that cannot be judged so, which in enforce mode is not forwarded
//!   and in observe mode is told (`artifacts.rs`);
//! - a private file over `ARTIFACTS_LIMIT`, or of more than `MAX_LINES`
//!   lines, is not forwarded at all.
//!
//! Each such refusal is named on standard error, never with a value, and
//! the step then fails (`status::with_forwarding`). The step's summary is
//! forwarded as it is.
//!
//! This is built and tested on every system: it is plain file work.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::artifacts::{Judge, Judged};

/// The most read from one private file; one larger is not forwarded.
/// GitHub limits a step's summary to 1 MiB (its workflow commands page), so
/// this is well above anything GitHub takes.
pub const LIMIT: u64 = 16 << 20;

/// GitHub caps a step's `GITHUB_ARTIFACTS` at 1 MiB (its workflow commands page
/// and variables reference); a private one larger is not forwarded.
pub const ARTIFACTS_LIMIT: u64 = 1 << 20;

/// How many entries of one file the summary line names; the rest are
/// counted.
pub const SHOWN: usize = 100;

/// The most lines of one file read. A step's files hold lines by the dozen;
/// a file past this is not forwarded at all, whatever its bytes, so that
/// millions of lines, each of a byte or two, cost neither the time nor the
/// memory of being told apart: the bytes read to `LIMIT` are 16 million
/// lines.
pub const MAX_LINES: usize = 1_000_000;

/// The loader's variables that load other code.
pub const LOADER: [&str; 3] = ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"];

/// Variables by which programs that later steps run outside every session,
/// Node for an action's `post` above all, load other code as they start:
/// Node's options and its cache of compiled modules; OpenSSL's
/// configuration, which may name modules to load, with its folders of them;
/// glibc's character set modules; and for bash, the file it reads before a
/// script, and the options and trace prompt it takes from its environment.
/// GitHub refuses `NODE_OPTIONS` there itself. A job that needs one of the
/// others gives it in its workflow. `NODE_PATH` and `PYTHONPATH` only add
/// places a module is looked for by name, and builds set them for later
/// steps, so they are left.
pub const LOADS_CODE: [&str; 10] = [
    "NODE_OPTIONS",
    "NODE_COMPILE_CACHE",
    "OPENSSL_CONF",
    "OPENSSL_CONF_INCLUDE",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
    "GCONV_PATH",
    "BASH_ENV",
    "SHELLOPTS",
    "PS4",
];

/// How the names begin by which bash takes functions from its environment,
/// each of which may stand in for a command of a later step.
pub const FUNCTIONS: &str = "BASH_FUNC_";

fn loads_code(name: &[u8]) -> bool {
    // Asked of as many names as a file has lines, a million at most, so what
    // begins as none of these does is passed at once.
    if !matches!(name.first(), Some(b'B' | b'G' | b'L' | b'N' | b'O' | b'P' | b'S')) {
        return false;
    }
    LOADER.iter().chain(&LOADS_CODE).any(|l| l.as_bytes() == name) || name.starts_with(FUNCTIONS.as_bytes())
}

/// npm's variable that, with lineage's package markers
/// (`lineage::MARKER_VARIABLES`), marks a process as a package's script.
pub const LIFECYCLE: &str = "npm_lifecycle_event";

/// Whether `name` is a variable lineage reads to know a package's script.
fn marks_a_script(name: &[u8]) -> bool {
    name == LIFECYCLE.as_bytes() || lineage::MARKER_VARIABLES.iter().any(|m| m.as_bytes() == name)
}

/// Whether `name` is one `environment::LOCATED_CREDENTIALS` reads by
/// (R-032): kept back from `GITHUB_ENV` with the loader's variables, so a step
/// cannot set, say, `AWS_SHARED_CREDENTIALS_FILE` to `/dev/null` there and
/// switch the rule off for every later step in the job, the same attack shape
/// as a postinstall script that plants code for a later step to run.
fn is_located_variable(name: &[u8]) -> bool {
    crate::environment::matches_location_variable(name)
}

/// The variable naming the runner's temporary folder.
pub const TEMP: &str = "RUNNER_TEMP";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Env,
    Path,
    Output,
    Summary,
    Artifacts,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Env, Kind::Path, Kind::Output, Kind::Summary, Kind::Artifacts];

    /// The variable that names the file.
    pub fn variable(self) -> &'static str {
        match self {
            Kind::Env => "GITHUB_ENV",
            Kind::Path => "GITHUB_PATH",
            Kind::Output => "GITHUB_OUTPUT",
            Kind::Summary => "GITHUB_STEP_SUMMARY",
            Kind::Artifacts => "GITHUB_ARTIFACTS",
        }
    }

    /// The private file's name in the session's folder.
    fn file(self) -> &'static str {
        match self {
            Kind::Env => "env",
            Kind::Path => "path",
            Kind::Output => "output",
            Kind::Summary => "step_summary",
            Kind::Artifacts => "artifacts",
        }
    }

    /// The most read from the private file, given `limit` for all.
    fn limit(self, limit: u64) -> u64 {
        match self {
            Kind::Artifacts => limit.min(ARTIFACTS_LIMIT),
            Kind::Env | Kind::Path | Kind::Output | Kind::Summary => limit,
        }
    }
}

/// What a step's environment asks for: each command file it names, by
/// the real file, and whether it names a temporary folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    pub files: Vec<(Kind, PathBuf)>,
    pub temp: bool,
}

impl Wanted {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && !self.temp
    }
}

/// The last value of `name` in an environment, as a process started with
/// it would read it, if it is not empty.
fn last<'a>(env: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsString> {
    env.iter().rev().find(|(n, _)| n.as_bytes() == name.as_bytes()).map(|(_, v)| v).filter(|v| !v.is_empty())
}

pub fn wanted(env: &[(OsString, OsString)]) -> Wanted {
    Wanted {
        files: Kind::ALL.iter().filter_map(|k| last(env, k.variable()).map(|v| (*k, PathBuf::from(v)))).collect(),
        temp: last(env, TEMP).is_some(),
    }
}

/// A session's private files, in a folder of its own.
#[derive(Debug)]
pub struct Area {
    pub root: PathBuf,
    /// Each kind made private, by the real file it stands for.
    pub files: Vec<(Kind, PathBuf)>,
    pub temp: bool,
}

impl Area {
    pub fn private(&self, kind: Kind) -> PathBuf {
        self.root.join(kind.file())
    }

    pub fn temp_dir(&self) -> PathBuf {
        self.root.join("temp")
    }
}

/// Make the private files below `base`: a new folder only its owner may
/// use, an empty file for each kind wanted, and a folder for the
/// temporary one. With `owner`, as guard-session started as root makes
/// them for the job's account, each is given to it, the folder itself
/// last, so that nothing is the account's until all is made.
pub fn make(base: &Path, wanted: &Wanted, owner: Option<(u32, u32)>) -> io::Result<Area> {
    let mut template = base.join("guard-session.XXXXXX").into_os_string().into_vec();
    template.push(0);
    // SAFETY: mkdtemp rewrites the X's of a NUL-terminated template in
    // place, and makes the folder with mode 700.
    if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    template.pop();
    let area = Area { root: PathBuf::from(OsString::from_vec(template)), files: wanted.files.clone(), temp: wanted.temp };
    let made = (|| {
        for (kind, _) in &area.files {
            let f = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(area.private(*kind))?;
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
            }
        }
        if area.temp {
            DirBuilder::new().mode(0o700).create(area.temp_dir())?;
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::lchown(area.temp_dir(), Some(uid), Some(gid))?;
            }
        }
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::lchown(&area.root, Some(uid), Some(gid))?;
        }
        Ok(())
    })();
    match made {
        Ok(()) => Ok(area),
        Err(e) => {
            let _ = fs::remove_dir_all(&area.root);
            Err(e)
        }
    }
}

/// Point the command's environment at the private files, in place.
pub fn rewrite(env: &mut [(OsString, OsString)], area: &Area) {
    for (name, value) in env.iter_mut() {
        if let Some((kind, _)) = area.files.iter().find(|(k, _)| name.as_bytes() == k.variable().as_bytes()) {
            *value = area.private(*kind).into_os_string();
        } else if area.temp && name.as_bytes() == TEMP.as_bytes() {
            *value = area.temp_dir().into_os_string();
        }
    }
}

/// Where reading a file stopped, by line number, never its text.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed {
    pub line: usize,
    pub why: &'static str,
    /// The lines after it, which were not read.
    pub after: usize,
}

/// What reading a private file gives.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// What is forwarded, each entry's lines as they were.
    pub text: Vec<u8>,
    /// Each entry forwarded: its name, or the folder for `PATH`.
    pub names: Vec<Vec<u8>>,
    /// The variables other code is loaded by, not forwarded.
    pub dropped: Vec<Vec<u8>>,
    /// A located-credential variable (R-032), not forwarded: a separate list
    /// from `dropped`, since the reason is not the loader's.
    pub located: Vec<Vec<u8>>,
    /// The variables that mark a package's script, not forwarded.
    pub markers: Vec<Vec<u8>>,
    pub malformed: Option<Malformed>,
    /// Each line not forwarded on its own, by number: a declaration that
    /// holds a control character.
    pub refused_lines: Vec<usize>,
    /// Each declaration judged other than passing (`artifacts.rs`), by
    /// line: not forwarded in enforce mode, told in observe mode.
    pub judged: Vec<(usize, Judged)>,
}

/// What a file past [`MAX_LINES`] lines gives: nothing forwarded, and every
/// line named as not read.
fn too_many_lines(data: &[u8]) -> Option<Parsed> {
    let lines = data.iter().filter(|b| **b == b'\n').count() + usize::from(!data.is_empty() && !data.ends_with(b"\n"));
    (lines > MAX_LINES).then(|| Parsed { malformed: Some(Malformed { line: 1, why: "it has more than 1000000 lines", after: lines - 1 }), ..Parsed::default() })
}

/// A file's lines, split at line feeds only. A last line with no line
/// feed is a line; the empty piece after a final line feed is not.
fn lines_of(data: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    if data.is_empty() || data.ends_with(b"\n") {
        lines.pop();
    }
    lines
}

fn has_cr_or_nul(line: &[u8]) -> bool {
    line.iter().any(|b| *b == b'\r' || *b == 0)
}

/// A name GitHub's forms can carry unambiguously: printable ASCII, no space.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| (0x21..=0x7e).contains(b))
}

fn find(line: &[u8], what: &[u8]) -> Option<usize> {
    line.windows(what.len()).position(|w| w == what)
}

/// Read `GITHUB_ENV` or `GITHUB_OUTPUT`'s private file, keeping the
/// loader's variables, and those that mark a package's script, back if
/// `drop_loader`.
pub fn parse_pairs(data: &[u8], drop_loader: bool) -> Parsed {
    if let Some(past) = too_many_lines(data) {
        return past;
    }
    let lines = lines_of(data);
    let mut p = Parsed::default();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let stop = |why| Some(Malformed { line: i + 1, why, after: lines.len() - i - 1 });
        if line.is_empty() {
            i += 1;
            continue;
        }
        if has_cr_or_nul(line) {
            p.malformed = stop("it holds a carriage return or a NUL");
            break;
        }
        // GitHub's two forms: `=` before any `<<` is NAME=VALUE.
        let (name, end) = match (find(line, b"="), find(line, b"<<")) {
            (Some(eq), heredoc) if heredoc.is_none_or(|h| eq < h) => (&line[..eq], i),
            (_, Some(h)) => {
                let delimiter = &line[h + 2..];
                if delimiter.is_empty() {
                    p.malformed = stop("its NAME<<DELIMITER has no delimiter");
                    break;
                }
                let Some(k) = lines[i + 1..].iter().position(|l| *l == delimiter) else {
                    p.malformed = stop("no line after it closes its NAME<<DELIMITER");
                    break;
                };
                if lines[i + 1..i + 1 + k].iter().any(|l| has_cr_or_nul(l)) {
                    p.malformed = stop("its value holds a carriage return or a NUL");
                    break;
                }
                (&line[..h], i + 1 + k)
            }
            _ => {
                p.malformed = stop("it is neither NAME=VALUE nor NAME<<DELIMITER");
                break;
            }
        };
        if !valid_name(name) {
            p.malformed = stop("its name is empty or holds a space, a control character or a byte past ASCII");
            break;
        }
        if drop_loader && loads_code(name) {
            p.dropped.push(name.to_vec());
        } else if drop_loader && is_located_variable(name) {
            p.located.push(name.to_vec());
        } else if drop_loader && marks_a_script(name) {
            p.markers.push(name.to_vec());
        } else {
            for l in &lines[i..=end] {
                p.text.extend_from_slice(l);
                p.text.push(b'\n');
            }
            p.names.push(name.to_vec());
        }
        i = end + 1;
    }
    p
}

/// Read `GITHUB_PATH`'s private file: a folder on each line.
pub fn parse_paths(data: &[u8]) -> Parsed {
    if let Some(past) = too_many_lines(data) {
        return past;
    }
    let lines = lines_of(data);
    let mut p = Parsed::default();
    for (i, line) in lines.iter().enumerate() {
        if line.is_empty() {
            continue;
        }
        if has_cr_or_nul(line) {
            p.malformed = Some(Malformed { line: i + 1, why: "it holds a carriage return or a NUL", after: lines.len() - i - 1 });
            break;
        }
        p.text.extend_from_slice(line);
        p.text.push(b'\n');
        p.names.push(line.to_vec());
    }
    p
}

/// A control character: below the space, or DEL.
fn is_control(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

/// Read `GITHUB_ARTIFACTS`'s private file: a declaration on each line,
/// forwarded as written. Blank lines and comments are left out, and a line
/// holding a control character is not forwarded, on its own.
pub fn parse_artifacts(data: &[u8]) -> Parsed {
    if let Some(past) = too_many_lines(data) {
        return past;
    }
    let mut p = Parsed::default();
    for (i, line) in lines_of(data).into_iter().enumerate() {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if line.iter().any(|b| is_control(*b)) {
            p.refused_lines.push(i + 1);
            continue;
        }
        p.text.extend_from_slice(line);
        p.text.push(b'\n');
        p.names.push(line.to_vec());
    }
    p
}

/// Read `GITHUB_ARTIFACTS`'s private file as [`parse_artifacts`] does, and
/// judge each declaration that is left (`artifacts.rs`): in enforce mode one
/// of a file in a closed folder, or one that cannot be judged, is not
/// forwarded; in observe mode it is, and either way it is noted by line.
pub fn parse_artifacts_judged(data: &[u8], judge: &Judge) -> Parsed {
    if judge.is_idle() {
        return parse_artifacts(data);
    }
    if let Some(past) = too_many_lines(data) {
        return past;
    }
    let mut p = Parsed::default();
    for (i, line) in lines_of(data).into_iter().enumerate() {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if line.iter().any(|b| is_control(*b)) {
            p.refused_lines.push(i + 1);
            continue;
        }
        let judged = judge.judge(line);
        if judged != Judged::Pass {
            p.judged.push((i + 1, judged));
            if judge.enforce {
                continue;
            }
        }
        p.text.extend_from_slice(line);
        p.text.push(b'\n');
        p.names.push(line.to_vec());
    }
    p
}

/// What forwarding did, for guard-session to print and to judge the step.
#[derive(Debug, Default)]
pub struct Report {
    /// Lines for standard error, in order: the summary line first.
    pub lines: Vec<String>,
    /// Something was not forwarded on purpose: named in `lines`.
    pub refused: bool,
    /// Something could not be read, written or removed.
    pub failed: bool,
}

impl Report {
    pub fn all_forwarded(&self) -> bool {
        !self.refused && !self.failed
    }
}

/// Open a private file to read: never through a link, and never anything
/// but a regular file, so that a session cannot make guard-session wait on
/// a pipe or read a file of someone else's.
fn open_private(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    Ok(f)
}

/// Open a real command file to add to: never made, never through a link
/// at its end, and only a regular file.
fn open_real(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new().append(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    Ok(f)
}

/// A private file's bytes, or None if it is over `limit`.
fn read_private(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    open_private(path)?.take(limit + 1).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= limit).then_some(data))
}

/// A size for a message: whole MiB when it is that, else bytes.
fn size(bytes: u64) -> String {
    if bytes >= 1 << 20 && bytes.is_multiple_of(1 << 20) { format!("{} MiB", bytes >> 20) } else { format!("{bytes} bytes") }
}

/// A count and its noun, singular or plural.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Names for the summary line, the first `SHOWN` of them.
fn shown(kind: Kind, names: &[Vec<u8>]) -> String {
    let mut words: Vec<String> = names
        .iter()
        .take(SHOWN)
        .map(|n| match kind {
            // Validated: printable ASCII.
            Kind::Env | Kind::Output => String::from_utf8_lossy(n).into_owned(),
            Kind::Path | Kind::Summary | Kind::Artifacts => format!("{:?}", String::from_utf8_lossy(n)),
        })
        .collect();
    if names.len() > SHOWN {
        words.push(format!("and {} more", names.len() - SHOWN));
    }
    words.join(", ")
}

/// Forward each private file to its real one, name what was set, refused
/// and failed, and remove the private folder. Run as the job's account,
/// which judges each artifact declaration with `judge`.
pub fn forward(area: &Area, limit: u64, judge: &Judge) -> Report {
    let mut r = Report::default();
    let mut set: Vec<String> = Vec::new();
    let mut said: Vec<String> = Vec::new();
    for (kind, real) in &area.files {
        let var = kind.variable();
        let cap = kind.limit(limit);
        let data = match read_private(&area.private(*kind), cap) {
            Ok(Some(d)) => d,
            Ok(None) => {
                said.push(format!("guard-session: not forwarded: {var}, as the session wrote over {} to it", size(cap)));
                r.refused = true;
                continue;
            }
            Err(e) => {
                said.push(crate::status::failed(&format!("cannot read the session's {var}: {e}")));
                r.failed = true;
                continue;
            }
        };
        let parsed = match kind {
            Kind::Env => parse_pairs(&data, true),
            Kind::Output => parse_pairs(&data, false),
            Kind::Path => parse_paths(&data),
            Kind::Summary => Parsed { text: data.clone(), names: if data.is_empty() { Vec::new() } else { vec![format!("{} bytes", data.len()).into_bytes()] }, ..Parsed::default() },
            Kind::Artifacts => parse_artifacts_judged(&data, judge),
        };
        // A name kept back is kept back in observe mode too, as a later step's
        // own session could not be made, or its refusals not told, with it.
        let mut kept_back = |line: String| {
            r.refused |= judge.enforce;
            said.push(if judge.enforce { line } else { format!("{line}; the step does not fail for it, as guardd-linux is in observe mode") });
        };
        if !parsed.dropped.is_empty() {
            let (loader, other): (Vec<_>, Vec<_>) = parsed.dropped.iter().map(|n| String::from_utf8_lossy(n)).partition(|n| LOADER.contains(&n.as_ref()));
            for (names, whose) in [(loader, "the loader loads"), (other, "programs of later steps load")] {
                if !names.is_empty() {
                    kept_back(format!("guard-session: not forwarded: {var} {}, as {whose} other code by such variables", names.join(", ")));
                }
            }
        }
        if !parsed.located.is_empty() {
            let names: Vec<String> = parsed.located.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
            kept_back(format!(
                "guard-session: not forwarded: {var} {}, as a later step's own session would then read the file such a variable locates unrefused (R-032)",
                names.join(", ")
            ));
        }
        if !parsed.markers.is_empty() {
            let names: Vec<String> = parsed.markers.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
            kept_back(format!(
                "guard-session: not forwarded: {var} {}, as Guard knows a package's script by such variables",
                names.join(", ")
            ));
        }
        if let Some(m) = &parsed.malformed {
            said.push(format!(
                "guard-session: not forwarded: {var} from line {}, as {}, and the {} after it",
                m.line,
                m.why,
                count(m.after, "line", "lines")
            ));
            r.refused = true;
        }
        if let Some(first) = parsed.refused_lines.first() {
            let more = parsed.refused_lines.len() - 1;
            said.push(if more == 0 {
                format!("guard-session: not forwarded: {var} line {first}, as it holds a control character")
            } else {
                format!("guard-session: not forwarded: {var} line {first} and {}, as each holds a control character", count(more, "more line", "more lines"))
            });
            r.refused = true;
        }
        for (line, judged) in &parsed.judged {
            let why = match judged {
                Judged::Closed => "it declares a file in a folder closed to sessions",
                Judged::Unjudged(why) => why,
                Judged::Pass => continue,
            };
            if judge.enforce {
                said.push(format!("guard-session: not forwarded: {var} line {line}, as {why}"));
                r.refused = true;
            } else {
                said.push(match judged {
                    Judged::Closed => format!("guard-session: {var} line {line} declares a file in a folder closed to sessions; forwarded, as guardd-linux is in observe mode"),
                    _ => format!("guard-session: {var} line {line} cannot be judged, as {why}; forwarded, as guardd-linux is in observe mode"),
                });
            }
        }
        if parsed.text.is_empty() {
            continue;
        }
        match open_real(real).and_then(|mut f| f.write_all(&parsed.text)) {
            Ok(()) => set.push(match kind {
                Kind::Summary => format!("{var} {}", String::from_utf8_lossy(&parsed.names[0])),
                // By count alone: a declaration is a path or a reference.
                Kind::Artifacts => format!("{var} {}", count(parsed.names.len(), "declaration", "declarations")),
                _ => format!("{var} {}", shown(*kind, &parsed.names)),
            }),
            Err(e) => {
                said.push(crate::status::failed(&format!("cannot forward {var} to {}: {e}", real.display())));
                r.failed = true;
            }
        }
    }
    if area.temp {
        match fs::read_dir(area.temp_dir()).map(|d| d.count()) {
            Ok(0) => {}
            Ok(n) => said.push(format!(
                "guard-session: removed the session's own {TEMP}, which held {}; nothing in it reaches later steps",
                count(n, "entry", "entries")
            )),
            Err(e) => {
                said.push(crate::status::failed(&format!("cannot read the session's own {TEMP}: {e}")));
                r.failed = true;
            }
        }
    }
    if let Err(e) = fs::remove_dir_all(&area.root) {
        said.push(crate::status::failed(&format!("cannot remove the session's command files at {}: {e}", area.root.display())));
        r.failed = true;
    }
    if !set.is_empty() {
        r.lines.push(format!("guard-session: for later steps the session set {}", set.join("; ")));
    }
    r.lines.extend(said);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    fn names(p: &Parsed) -> Vec<String> {
        p.names.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect()
    }

    /// A fresh folder for one test, below the system's temporary folder.
    fn scratch(test: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-session-files-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("a scratch folder");
        d
    }

    #[test]
    fn both_documented_forms_are_read_and_forwarded_line_for_line() {
        let data = b"BUILD_MODE=release\n\nNOTES<<EOF\nline one\nline=two\nEOF\nEMPTY=\nURL=a=b\nLAST=no newline";
        let p = parse_pairs(data, true);
        assert_eq!(names(&p), ["BUILD_MODE", "NOTES", "EMPTY", "URL", "LAST"]);
        assert_eq!(p.text, b"BUILD_MODE=release\nNOTES<<EOF\nline one\nline=two\nEOF\nEMPTY=\nURL=a=b\nLAST=no newline\n");
        assert_eq!(p.malformed, None);
        assert!(p.dropped.is_empty());
        // What is forwarded reads back the same.
        assert_eq!(parse_pairs(&p.text, true), Parsed { text: p.text.clone(), ..p });
    }

    #[test]
    fn an_equals_sign_before_the_heredoc_mark_makes_one_line_and_after_it_a_delimiter() {
        let p = parse_pairs(b"A=x<<y\nB<<C=D\nvalue\nC=D\n", false);
        assert_eq!(names(&p), ["A", "B"]);
        assert_eq!(p.malformed, None);
    }

    #[test]
    fn the_loaders_variables_are_kept_back_in_either_form_and_only_from_the_environment() {
        let data = b"LD_PRELOAD=/tmp/x.so\nKEEP=1\nLD_AUDIT<<EOF\n/tmp/a.so\nEOF\nLD_LIBRARY_PATH=/tmp/lib\nld_preload=lower\n";
        let p = parse_pairs(data, true);
        assert_eq!(names(&p), ["KEEP", "ld_preload"]);
        let dropped: Vec<_> = p.dropped.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
        assert_eq!(dropped, ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"]);
        assert_eq!(p.text, b"KEEP=1\nld_preload=lower\n");
        let outputs = parse_pairs(data, false);
        assert!(outputs.dropped.is_empty());
        assert_eq!(names(&outputs).len(), 5);
    }

    /// A step cannot set a located-credential variable (R-032) for a later
    /// step, as a postinstall script's own plant for a later step would, so
    /// this is kept back from `GITHUB_ENV` as the loader's variables already
    /// are, both of npm's own spellings included.
    #[test]
    fn located_credential_variables_are_kept_back_from_the_environment() {
        let data = b"AWS_SHARED_CREDENTIALS_FILE=/dev/null\nKEEP=1\nNpm_Config_Userconfig<<EOF\n/dev/null\nEOF\nGOOGLE_APPLICATION_CREDENTIALS=/dev/null\n";
        let p = parse_pairs(data, true);
        assert_eq!(names(&p), ["KEEP"]);
        assert!(p.dropped.is_empty(), "the reason is not the loader's");
        let located: Vec<_> = p.located.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
        assert_eq!(located, ["AWS_SHARED_CREDENTIALS_FILE", "Npm_Config_Userconfig", "GOOGLE_APPLICATION_CREDENTIALS"], "npm's own variable kept back under an odd case too");
        assert_eq!(p.text, b"KEEP=1\n");
        let outputs = parse_pairs(data, false);
        assert!(outputs.located.is_empty());
        assert_eq!(names(&outputs).len(), 4);
    }

    /// The variables lineage reads to know a package's script,
    /// set for later steps, would make every later step's guard-session a
    /// script's session, which the control socket refuses. So they are kept
    /// back from the environment, each named, as the loader's are.
    #[test]
    fn the_variables_that_mark_a_packages_script_are_kept_back_from_the_environment() {
        let data = b"npm_lifecycle_event=postinstall\nKEEP=1\nPIP_REQ_TRACKER<<EOF\n/tmp/t\nEOF\nDENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1\nNPM_LIFECYCLE_EVENT=upper\n";
        let p = parse_pairs(data, true);
        assert_eq!(names(&p), ["KEEP", "NPM_LIFECYCLE_EVENT"]);
        let marked: Vec<_> = p.markers.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect();
        assert_eq!(marked, ["npm_lifecycle_event", "PIP_REQ_TRACKER", "DENO_INTERNAL_IS_LIFECYCLE_SCRIPT"]);
        assert_eq!(p.text, b"KEEP=1\nNPM_LIFECYCLE_EVENT=upper\n");
        for m in lineage::MARKER_VARIABLES {
            assert!(parse_pairs(format!("{m}=1\n").as_bytes(), true).names.is_empty(), "{m}");
        }
        let outputs = parse_pairs(data, false);
        assert!(outputs.markers.is_empty(), "an output sets no variable");
    }

    #[test]
    fn nothing_is_forwarded_from_the_first_malformed_line_on() {
        for (data, line, why) in [
            (&b"A=1\nnot an entry\nB=2\n"[..], 2, "neither"),
            (b"A=1\n=no name\nB=2\n", 2, "its name"),
            (b"A=1\nTWO WORDS=x\nB=2\n", 2, "its name"),
            (b"A=1\nNAME\xc3\xa9=x\n", 2, "its name"),
            (b"A=1\nX<<\nB=2\n", 2, "no delimiter"),
            (b"A=1\nX<<EOF\nB=2\n", 2, "closes"),
            (b"A=1\r\nB=2\n", 1, "carriage return"),
            (b"A=1\nB=2\rLD_PRELOAD=/tmp/x.so\n", 2, "carriage return"),
            (b"A=1\nX<<EOF\nv\rLD_PRELOAD=y\nEOF\nB=2\n", 2, "value holds"),
            (b"A=1\nX<<EOF\r\nEOF\nLD_PRELOAD=y\nEOF\r\n", 2, "carriage return"),
            (b"A=1\nB=\x002\n", 2, "NUL"),
        ] {
            let p = parse_pairs(data, true);
            let m = p.malformed.as_ref().unwrap_or_else(|| panic!("{:?} was read whole", String::from_utf8_lossy(data)));
            assert_eq!(m.line, line, "{:?}", String::from_utf8_lossy(data));
            assert!(m.why.contains(why), "{}: {}", why, m.why);
            assert_eq!(m.after, lines_of(data).len() - line);
            if line > 1 {
                assert_eq!(p.text, b"A=1\n", "only what came before it");
            } else {
                assert!(p.text.is_empty());
            }
            assert!(!p.names.iter().any(|n| n == b"LD_PRELOAD" || n == b"B"));
        }
    }

    #[test]
    fn a_folder_per_line_is_read_for_path_and_a_carriage_return_stops_it() {
        let p = parse_paths(b"/opt/tool/bin\n\n/home/runner/.local/bin\nrelative/bin\n");
        assert_eq!(names(&p), ["/opt/tool/bin", "/home/runner/.local/bin", "relative/bin"]);
        assert_eq!(p.text, b"/opt/tool/bin\n/home/runner/.local/bin\nrelative/bin\n");
        let p = parse_paths(b"/a\n/b\r/c\n/d\n");
        assert_eq!(names(&p), ["/a"]);
        assert_eq!(p.malformed, Some(Malformed { line: 2, why: "it holds a carriage return or a NUL", after: 1 }));
    }

    #[test]
    fn each_declaration_is_forwarded_as_written_and_a_line_with_a_control_character_alone_is_dropped() {
        let data = b"dist/app.tar.gz\n\n# a comment\rLD_PRELOAD\n/home/runner/work/app/app/sbom.json\nfile://out/report.txt\noci://ghcr.io/o/app@sha256:0123abcd\nghcr.io/o/app@sha256:4567\nbad\rline\nwith\ttab\nescape\x1b[0m\nnul\x00here\ndel\x7f\nlast with no newline";
        let p = parse_artifacts(data);
        assert_eq!(
            names(&p),
            [
                "dist/app.tar.gz",
                "/home/runner/work/app/app/sbom.json",
                "file://out/report.txt",
                "oci://ghcr.io/o/app@sha256:0123abcd",
                "ghcr.io/o/app@sha256:4567",
                "last with no newline"
            ]
        );
        assert_eq!(
            p.text,
            b"dist/app.tar.gz\n/home/runner/work/app/app/sbom.json\nfile://out/report.txt\noci://ghcr.io/o/app@sha256:0123abcd\nghcr.io/o/app@sha256:4567\nlast with no newline\n"
        );
        // A comment is left out whole, so what follows a carriage return in
        // it never reaches a reader that ends lines there.
        assert_eq!(p.refused_lines, [8, 9, 10, 11, 12]);
        assert_eq!(p.malformed, None);
        assert!(p.dropped.is_empty());
        // What is forwarded reads back the same.
        assert_eq!(parse_artifacts(&p.text), Parsed { text: p.text.clone(), names: p.names.clone(), ..Parsed::default() });
        assert_eq!(parse_artifacts(b"\n\n# only comments\n"), Parsed::default());
    }

    #[test]
    fn a_large_file_of_many_entries_or_one_long_value_reads_without_trouble() {
        let mut many = Vec::new();
        for i in 0..100_000 {
            many.extend_from_slice(format!("NAME_{i}=value {i}\n").as_bytes());
        }
        let p = parse_pairs(&many, true);
        assert_eq!(p.names.len(), 100_000);
        assert_eq!(p.text, many);
        let mut long = b"BIG<<END\n".to_vec();
        long.extend(std::iter::repeat_n(b'x', 4 << 20));
        long.extend_from_slice(b"\nEND\n");
        let p = parse_pairs(&long, true);
        assert_eq!(names(&p), ["BIG"]);
        assert_eq!(p.text, long);
        // A long line with no form, and a file of nothing but line feeds.
        assert!(parse_pairs(&vec![b'x'; 1 << 20], true).malformed.is_some());
        assert_eq!(parse_pairs(&vec![b'\n'; MAX_LINES], true), Parsed::default());
    }

    #[test]
    fn the_environment_names_what_is_made_private_and_is_pointed_at_it() {
        let mut env = vec![
            (os("PATH"), os("/usr/bin")),
            (os("GITHUB_ENV"), os("/runner/_temp/_runner_file_commands/set_env_1")),
            (os("GITHUB_PATH"), os("")),
            (os("GITHUB_OUTPUT"), os("/runner/first")),
            (os("GITHUB_OUTPUT"), os("/runner/_temp/_runner_file_commands/set_output_1")),
            (os("RUNNER_TEMP"), os("/runner/_temp")),
        ];
        let w = wanted(&env);
        assert_eq!(
            w.files,
            [(Kind::Env, PathBuf::from("/runner/_temp/_runner_file_commands/set_env_1")), (Kind::Output, PathBuf::from("/runner/_temp/_runner_file_commands/set_output_1"))]
        );
        assert!(w.temp);
        assert!(wanted(&[(os("PATH"), os("/usr/bin"))]).is_empty());
        let base = scratch("rewrite");
        let area = make(&base, &w, None).expect("the area");
        rewrite(&mut env, &area);
        assert_eq!(env[0], (os("PATH"), os("/usr/bin")));
        assert_eq!(env[1].1, area.private(Kind::Env).into_os_string());
        assert_eq!(env[2].1, os(""), "an empty one is left");
        assert_eq!(env[3].1, area.private(Kind::Output).into_os_string());
        assert_eq!(env[4].1, area.private(Kind::Output).into_os_string());
        assert_eq!(env[5].1, area.temp_dir().into_os_string());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_private_folder_is_its_owners_alone_and_starts_empty() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("make");
        let w = Wanted { files: Kind::ALL.iter().map(|k| (*k, base.join(k.file()))).collect(), temp: true };
        let area = make(&base, &w, None).expect("the area");
        assert!(area.root.starts_with(&base));
        assert_eq!(fs::metadata(&area.root).expect("root").permissions().mode() & 0o777, 0o700);
        for k in Kind::ALL {
            let m = fs::symlink_metadata(area.private(k)).expect("a private file");
            assert!(m.is_file() && m.len() == 0);
            assert_eq!(m.permissions().mode() & 0o077, 0, "{k:?}");
        }
        assert_eq!(fs::metadata(area.temp_dir()).expect("temp").permissions().mode() & 0o777, 0o700);
        let again = make(&base, &w, None).expect("a second area");
        assert_ne!(again.root, area.root);
        let _ = fs::remove_dir_all(&base);
    }

    /// A step's real files, empty, and a session's area for them.
    fn job(test: &str) -> (PathBuf, Area) {
        let base = scratch(test);
        let real = base.join("runner");
        fs::create_dir(&real).expect("the runner's folder");
        let mut files = Vec::new();
        for k in Kind::ALL {
            fs::write(real.join(k.file()), b"").expect("a real file");
            files.push((k, real.join(k.file())));
        }
        let area = make(&base, &Wanted { files, temp: true }, None).expect("the area");
        (base, area)
    }

    fn real(base: &Path, kind: Kind) -> Vec<u8> {
        fs::read(base.join("runner").join(kind.file())).expect("a real file")
    }

    #[test]
    fn what_the_session_set_is_forwarded_named_and_its_folder_removed() {
        let (base, area) = job("forward");
        fs::write(area.private(Kind::Env), b"BUILD_MODE=release\nNOTES<<EOF\na\nb\nEOF\n").expect("env");
        fs::write(area.private(Kind::Path), b"/opt/stand-in/bin\n").expect("path");
        fs::write(area.private(Kind::Output), b"version=1.2.3\n").expect("output");
        fs::write(area.private(Kind::Summary), b"## Stand-in summary\n").expect("summary");
        // A real file the step already wrote to keeps what it had.
        fs::write(base.join("runner/env"), b"EARLIER=1\n").expect("earlier");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.all_forwarded(), "{:?}", r.lines);
        assert_eq!(
            r.lines,
            [
                "guard-session: for later steps the session set GITHUB_ENV BUILD_MODE, NOTES; GITHUB_PATH \"/opt/stand-in/bin\"; GITHUB_OUTPUT version; GITHUB_STEP_SUMMARY 20 bytes"
            ]
        );
        assert_eq!(real(&base, Kind::Env), b"EARLIER=1\nBUILD_MODE=release\nNOTES<<EOF\na\nb\nEOF\n");
        assert_eq!(real(&base, Kind::Path), b"/opt/stand-in/bin\n");
        assert_eq!(real(&base, Kind::Output), b"version=1.2.3\n");
        assert_eq!(real(&base, Kind::Summary), b"## Stand-in summary\n");
        assert!(!area.root.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_session_that_set_nothing_says_nothing_and_leaves_the_real_files_alone() {
        let (base, area) = job("nothing");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.all_forwarded() && r.lines.is_empty(), "{:?}", r.lines);
        for k in Kind::ALL {
            assert!(real(&base, k).is_empty());
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refusals_are_named_without_a_value_and_the_rest_still_goes() {
        let (base, area) = job("refused");
        let stand_in = "stand-in-value-for-the-test";
        fs::write(area.private(Kind::Env), format!("KEEP=1\nLD_PRELOAD=/tmp/{stand_in}.so\nbroken {stand_in}\nAFTER=2\n")).expect("env");
        fs::write(area.private(Kind::Output), vec![b'x'; 2048]).expect("output");
        fs::write(area.temp_dir().join("left-behind"), b"x").expect("temp");
        let r = forward(&area, 1024, &Judge::new(&[], None, true));
        assert!(r.refused && !r.failed);
        assert!(!r.lines.iter().any(|l| l.contains(stand_in)), "{:?}", r.lines);
        assert_eq!(r.lines[0], "guard-session: for later steps the session set GITHUB_ENV KEEP");
        for said in [
            "guard-session: not forwarded: GITHUB_ENV LD_PRELOAD, as the loader loads other code by such variables",
            "guard-session: not forwarded: GITHUB_ENV from line 3, as it is neither NAME=VALUE nor NAME<<DELIMITER, and the 1 line after it",
            "guard-session: not forwarded: GITHUB_OUTPUT, as the session wrote over 1024 bytes to it",
            "guard-session: removed the session's own RUNNER_TEMP, which held 1 entry; nothing in it reaches later steps",
        ] {
            assert!(r.lines.iter().any(|l| l == said), "{said}: {:?}", r.lines);
        }
        assert_eq!(real(&base, Kind::Env), b"KEEP=1\n");
        assert!(real(&base, Kind::Output).is_empty());
        assert!(!area.root.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn links_and_pipes_are_never_followed_or_waited_on() {
        let (base, area) = job("links");
        // The session swaps its private file for a link to a file it may
        // not change, and the real one for a link to another file.
        let target = base.join("not-the-sessions");
        fs::write(&target, b"ORIGINAL=1\n").expect("target");
        fs::remove_file(area.private(Kind::Env)).expect("rm");
        std::os::unix::fs::symlink(&target, area.private(Kind::Env)).expect("link");
        fs::write(area.private(Kind::Output), b"out=1\n").expect("output");
        fs::remove_file(base.join("runner/output")).expect("rm");
        std::os::unix::fs::symlink(&target, base.join("runner/output")).expect("link");
        // And its summary for a pipe no one writes.
        fs::remove_file(area.private(Kind::Summary)).expect("rm");
        let fifo = std::ffi::CString::new(area.private(Kind::Summary).into_os_string().into_vec()).expect("a path");
        // SAFETY: makes a pipe at a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.failed, "{:?}", r.lines);
        assert!(r.lines.iter().any(|l| l.starts_with("guard-session: failed: cannot read the session's GITHUB_ENV")), "{:?}", r.lines);
        assert!(r.lines.iter().any(|l| l.starts_with("guard-session: failed: cannot forward GITHUB_OUTPUT")), "{:?}", r.lines);
        assert!(r.lines.iter().any(|l| l.contains("GITHUB_STEP_SUMMARY: it is not a regular file")), "{:?}", r.lines);
        assert_eq!(fs::read(&target).expect("target"), b"ORIGINAL=1\n");
        assert!(!area.root.exists(), "removed, links and pipe with it");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn declarations_are_forwarded_and_told_by_count_and_refused_lines_by_number_alone() {
        let (base, area) = job("artifacts");
        let stand_in = "stand-in-path-for-the-test";
        let declared = format!("dist/{stand_in}.tgz\n# not one\n\noci://ghcr.io/o/app@sha256:0123\n{stand_in}\r/etc/x\n{stand_in}\x1b\n");
        fs::write(area.private(Kind::Artifacts), declared).expect("artifacts");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.refused && !r.failed, "{:?}", r.lines);
        assert!(!r.lines.iter().any(|l| l.contains(stand_in)), "{:?}", r.lines);
        assert_eq!(
            r.lines,
            [
                "guard-session: for later steps the session set GITHUB_ARTIFACTS 2 declarations",
                "guard-session: not forwarded: GITHUB_ARTIFACTS line 5 and 1 more line, as each holds a control character",
            ]
        );
        assert_eq!(real(&base, Kind::Artifacts), format!("dist/{stand_in}.tgz\noci://ghcr.io/o/app@sha256:0123\n").as_bytes());
        assert!(!area.root.exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// In enforce mode a declaration of a file in
    /// a closed folder is not forwarded, named by its line alone, and the
    /// step then fails; in observe mode it is forwarded and told.
    #[test]
    fn a_declared_file_in_a_closed_folder_is_refused_in_enforce_mode_and_told_in_observe_mode() {
        let declared = "dist/app.tar\n/w/_temp/stand-in-token\n../../_temp/stand-in-token\nfile:///w/_temp/stand-in-token\n";
        let closed = [PathBuf::from("/w/_temp")];
        let (base, area) = job("artifacts-closed");
        fs::write(area.private(Kind::Artifacts), declared).expect("artifacts");
        let r = forward(&area, LIMIT, &Judge::new(&closed, Some(std::ffi::OsStr::new("/w/repo/repo")), true));
        assert!(r.refused && !r.failed, "{:?}", r.lines);
        assert!(!r.lines.iter().any(|l| l.contains("stand-in-token")), "{:?}", r.lines);
        assert_eq!(r.lines[0], "guard-session: for later steps the session set GITHUB_ARTIFACTS 1 declaration");
        for n in 2..=4 {
            assert!(r.lines.contains(&format!("guard-session: not forwarded: GITHUB_ARTIFACTS line {n}, as it declares a file in a folder closed to sessions")), "{n}: {:?}", r.lines);
        }
        assert_eq!(real(&base, Kind::Artifacts), b"dist/app.tar\n");
        let _ = fs::remove_dir_all(&base);
        let (base, area) = job("artifacts-observed");
        fs::write(area.private(Kind::Artifacts), declared).expect("artifacts");
        let r = forward(&area, LIMIT, &Judge::new(&closed, Some(std::ffi::OsStr::new("/w/repo/repo")), false));
        assert!(r.all_forwarded(), "{:?}", r.lines);
        assert!(r.lines.contains(&"guard-session: GITHUB_ARTIFACTS line 2 declares a file in a folder closed to sessions; forwarded, as guardd-linux is in observe mode".to_owned()), "{:?}", r.lines);
        assert_eq!(real(&base, Kind::Artifacts), declared.as_bytes());
        let _ = fs::remove_dir_all(&base);

        let (base, area) = job("artifacts-one");
        fs::write(area.private(Kind::Artifacts), b"bad\x00line\nout/report.txt\n").expect("artifacts");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert_eq!(
            r.lines,
            [
                "guard-session: for later steps the session set GITHUB_ARTIFACTS 1 declaration",
                "guard-session: not forwarded: GITHUB_ARTIFACTS line 1, as it holds a control character",
            ]
        );
        assert_eq!(real(&base, Kind::Artifacts), b"out/report.txt\n");
        let _ = fs::remove_dir_all(&base);

        // GITHUB_ARTIFACTS is made private where it names a file, and only then.
        let env = [(os("GITHUB_ARTIFACTS"), os("/runner/_temp/_runner_file_commands/artifacts_1"))];
        assert_eq!(wanted(&env).files, [(Kind::Artifacts, PathBuf::from("/runner/_temp/_runner_file_commands/artifacts_1"))]);
        assert!(wanted(&[(os("GITHUB_ARTIFACTS"), os(""))]).is_empty());
    }

    #[test]
    fn declarations_over_1_mib_are_not_forwarded_whatever_the_limit_for_the_rest() {
        let line = format!("{}\n", "d".repeat(1023));
        let exactly = line.repeat((ARTIFACTS_LIMIT / 1024) as usize);
        assert_eq!(exactly.len() as u64, ARTIFACTS_LIMIT);
        let (base, area) = job("artifacts-limit");
        fs::write(area.private(Kind::Artifacts), &exactly).expect("artifacts");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.all_forwarded(), "{:?}", r.lines);
        assert_eq!(r.lines, ["guard-session: for later steps the session set GITHUB_ARTIFACTS 1024 declarations"]);
        assert_eq!(real(&base, Kind::Artifacts), exactly.as_bytes());
        let _ = fs::remove_dir_all(&base);

        let over = format!("{exactly}x\n");
        let (base, area) = job("artifacts-over");
        fs::write(area.private(Kind::Artifacts), &over).expect("artifacts");
        // A summary as large is under the limit for the rest, and goes.
        fs::write(area.private(Kind::Summary), &over).expect("summary");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.refused && !r.failed, "{:?}", r.lines);
        assert_eq!(
            r.lines,
            [
                format!("guard-session: for later steps the session set GITHUB_STEP_SUMMARY {} bytes", over.len()),
                "guard-session: not forwarded: GITHUB_ARTIFACTS, as the session wrote over 1 MiB to it".to_owned(),
            ]
        );
        assert!(real(&base, Kind::Artifacts).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_real_file_that_is_missing_is_not_made() {
        let (base, area) = job("missing");
        fs::write(area.private(Kind::Path), b"/opt/x\n").expect("path");
        fs::remove_file(base.join("runner/path")).expect("rm");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.failed);
        assert!(!base.join("runner/path").exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// Node, which runs the actions after this step, outside every session,
    /// loads what these name as it starts.
    #[test]
    fn what_a_later_actions_node_would_load_is_kept_back_from_the_environment_and_said() {
        let data = b"OPENSSL_CONF=/w/x.cnf\nKEEP=1\nOPENSSL_MODULES=/w\nOPENSSL_ENGINES=/w\nGCONV_PATH<<E\n/w\nE\nNODE_OPTIONS=--require=/w/x.js\nNODE_PATH=/w\nSSL_CERT_FILE=/w/ca\n";
        let p = parse_pairs(data, true);
        assert_eq!(names(&p), ["KEEP", "NODE_PATH", "SSL_CERT_FILE"]);
        assert_eq!(p.dropped.len(), 5);
        assert!(parse_pairs(data, false).dropped.is_empty(), "an output sets no variable");
        let (base, area) = job("loads");
        fs::write(area.private(Kind::Env), "OPENSSL_CONF=/w/x.cnf\n").expect("env");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.refused);
        assert!(r.lines.iter().any(|l| l == "guard-session: not forwarded: GITHUB_ENV OPENSSL_CONF, as programs of later steps load other code by such variables"), "{:?}", r.lines);
        let _ = fs::remove_dir_all(&base);
        let usage = crate::args::USAGE.replace("\n  ", " ");
        for v in LOADS_CODE.iter().chain([&FUNCTIONS]) {
            assert!(usage.contains(v), "{v}");
        }
    }

    /// What bash takes from its environment is kept back as Node's is, and an
    /// application's own `ENV` or `PYTHONPATH` is not.
    #[test]
    fn what_a_later_steps_bash_or_nodes_cache_would_load_is_kept_back() {
        let data = b"BASH_ENV=/w/x\nNODE_COMPILE_CACHE=/w/c\nOPENSSL_CONF_INCLUDE=/w\nSHELLOPTS=xtrace\nPS4=x\nBASH_FUNC_ls%%=() { :; }\nBASH_FUNC_id%%<<E\n() { :\n}\nE\nENV=production\nMY_BASH_FUNC_x=1\nPYTHONPATH=/w\n";
        let p = parse_pairs(data, true);
        assert_eq!(names(&p), ["ENV", "MY_BASH_FUNC_x", "PYTHONPATH"]);
        assert_eq!(p.dropped.len(), 7);
    }

    /// Observe mode fails no step for a name it keeps back, and says so; what
    /// cannot be read as entries fails one in either mode, as before.
    #[test]
    fn a_name_kept_back_fails_the_step_in_enforce_mode_alone() {
        for name in ["LD_PRELOAD", "NODE_COMPILE_CACHE", "AWS_SHARED_CREDENTIALS_FILE", LIFECYCLE] {
            for enforce in [true, false] {
                let (base, area) = job("kept-back");
                fs::write(area.private(Kind::Env), format!("{name}=x\nKEEP=1\n")).expect("env");
                let r = forward(&area, LIMIT, &Judge::new(&[], None, enforce));
                assert_eq!(r.all_forwarded(), !enforce, "{name}: {:?}", r.lines);
                let line = r.lines.iter().find(|l| l.contains("not forwarded")).expect("said");
                assert!(line.contains(name), "{line}");
                assert_eq!(line.ends_with("; the step does not fail for it, as guardd-linux is in observe mode"), !enforce, "{line}");
                assert_eq!(fs::read_to_string(base.join("runner/env")).expect("env"), "KEEP=1\n");
                let _ = fs::remove_dir_all(&base);
            }
        }
        let (base, area) = job("malformed-observed");
        fs::write(area.private(Kind::Env), "not an entry\n").expect("env");
        assert!(!forward(&area, LIMIT, &Judge::new(&[], None, false)).all_forwarded());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_usage_states_the_limit_and_the_loaders_variables_in_force() {
        let usage = crate::args::USAGE.replace("\n  ", " ");
        assert!(usage.contains(&format!("over {}", size(LIMIT))), "{usage}");
        assert!(usage.contains(&format!("{} over {}", Kind::Artifacts.variable(), size(ARTIFACTS_LIMIT))), "{usage}");
        assert!(usage.contains(&format!("{}, {} or {}", LOADER[0], LOADER[1], LOADER[2])), "{usage}");
        for k in Kind::ALL {
            assert!(usage.contains(k.variable()), "{k:?}");
        }
    }

    #[test]
    fn the_summary_line_names_at_most_shown_entries_and_counts_the_rest() {
        let many: Vec<Vec<u8>> = (0..SHOWN + 5).map(|i| format!("N{i}").into_bytes()).collect();
        let line = shown(Kind::Env, &many);
        assert!(line.starts_with("N0, N1, "));
        assert!(line.ends_with(&format!("N{}, and 5 more", SHOWN - 1)), "{line}");
        assert_eq!(shown(Kind::Path, &[b"/a b\x1b[0m".to_vec()]), "\"/a b\\u{1b}[0m\"");
    }

    #[test]
    fn a_file_of_more_lines_than_the_cap_is_not_forwarded_and_is_named_whole() {
        assert_eq!(MAX_LINES, 1_000_000);
        let usage = crate::args::USAGE.replace("\n  ", " ");
        assert!(usage.contains("of more than 1,000,000 lines"), "{usage}");
        assert!(too_many_lines(b"x\n").is_none() && too_many_lines(b"").is_none());
        let (base, area) = job("lines");
        let past = b"A=1\n".repeat(MAX_LINES + 1);
        fs::write(area.private(Kind::Env), &past).expect("env");
        fs::write(area.private(Kind::Path), b"/opt/stand-in/bin\n").expect("path");
        let r = forward(&area, LIMIT, &Judge::new(&[], None, true));
        assert!(r.refused && !r.failed, "{:?}", r.lines);
        assert_eq!(
            r.lines,
            [
                "guard-session: for later steps the session set GITHUB_PATH \"/opt/stand-in/bin\"".to_owned(),
                format!("guard-session: not forwarded: GITHUB_ENV from line 1, as it has more than 1000000 lines, and the {MAX_LINES} lines after it"),
            ]
        );
        assert!(real(&base, Kind::Env).is_empty(), "nothing of it was forwarded");
        let _ = fs::remove_dir_all(&base);
    }
}
