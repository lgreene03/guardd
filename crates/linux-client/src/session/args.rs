//! Command-line parsing for `guard-session`. Options come first; the first
//! word that is not one, or the word after `--`, starts the command, so a
//! shell template such as `guard-session bash --noprofile --norc {0}` hands
//! every word after `bash` to bash.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub const USAGE: &str = "\
usage: guard-session [--secret NAME]... [--keep NAME]... [--user ACCOUNT]
                     [--read PATH]... [--closed FOLDER]... [--readable FILE]...
                     [--observed FOLDER]... [--read-only FOLDER]...
                     [--writable FOLDER]...
                     [--on-block fail|tell] [--allow-agents] [--allow-missing]
                     [--] COMMAND [ARG]...
       guard-session --job-started | --job-completed

  Runs COMMAND confined from its first process, as a CI job's step that
  runs package code. Linux only.
  COMMAND's environment loses every variable guard-launch's patterns match,
  each NAME given with --secret, and each value that holds a URL with a
  password, but keeps each NAME given with --keep. COMMAND gets
  no_new_privs, so sudo and every other set-user-ID program give it
  nothing, no capabilities, a Landlock domain of its own, so it cannot
  inspect a process outside it, as by reading its environment, and a
  session of its own, with no controlling terminal. Descriptors past 2 are
  not passed on to it. Started as root, guard-session also gives COMMAND a
  PID namespace with its own /proc, so no process outside can be seen, and
  runs it as the child of that namespace's first process, so every process
  left in the session ends when COMMAND does; it drops every supplementary
  group and every capability in the bounding set, and runs COMMAND as
  ACCOUNT, which must then be given, or else as the account that started
  guard-session when it started itself through sudo.
  Started as another account, guard-session first asks guardd-linux, at
  its account socket /run/guard-linux-account/account.sock where that is
  offered, to make the session as root, run as this account alone, with
  every measure and no --allow-missing; it passes on its standard input,
  output and error and its working folder, stays the step's process,
  passes on the signals below, and exits with the step's status.
  Otherwise, or if guardd-linux does not, it starts itself again as
  root through sudo -n, with the same arguments and its cleaned
  environment, if sudo allows that without a password; if not, the
  measures that need root cannot be applied.
  --from-guardd UID:GID is guardd-linux's own, taken only as root from
  the guardd-linux beside guard-session. Every folder --closed names,
  file --readable names and place --read names is opened as the job's
  account, never as root.
  guard-session --job-started and --job-completed, the runner's hooks,
  open and end this account's job record in guardd-linux; the second
  prints what was refused, exits 1 if anything was in enforce mode, and
  125 if there is no record.
  ACCOUNT, or the account that starts guard-session, is never root's user
  or root's group; that is refused whatever --allow-missing says.
  --read PATH lets COMMAND read files and list folders only below each
  PATH given; without it the domain limits no reads.
  --closed FOLDER hides FOLDER from the session: in a mount namespace of
  the session's own, guard-session covers it with an empty file system
  that cannot be written, so nothing below it can be reached from the
  session by any name, and it cannot be renamed there. Only a file given
  with --readable stays readable below it; COMMAND's own arguments keep
  nothing. A working folder below FOLDER is entered again through the
  cover, and if it cannot be, COMMAND is not run. FOLDER may be a file,
  such as a runner's .env, which is then covered by an empty file that
  cannot be written, renamed over or removed; nothing on /proc may be
  closed. Hiding needs root.
  FOLDER is absolute, with no empty, `.` or `..` part, and neither / nor
  /tmp, which holds the session's own command files.
  Each folder above a closed or read-only one that ACCOUNT could rename is
  held in its place too: in the session it cannot be renamed, removed or
  replaced, and a rename or a hard link between it and a folder outside it
  is refused as one between two file systems is.
  --read-only FOLDER lets the session read FOLDER and change nothing in it:
  for the CI runner's own programs and the job's actions. FOLDER is as for
  --closed, and its own real path. Needs root.
  --writable FOLDER leaves FOLDER, in a --read-only one, as it is without
  it, but for any --read-only one in FOLDER itself: for the work folder in
  a runner's own. FOLDER is as for --read-only.
  --observed FOLDER names a folder closed to sessions that guard-session
  does not hide, as in observe mode; FOLDER is as for --closed.
  --readable FILE keeps FILE readable at its place, read-only, when it is
  below a closed FOLDER: for a file the session must read there, such as
  a CI step's script or the list GITHUB_ARTIFACTS_LIST names. It is kept
  only if it is there, a regular file, and its own real path, reached
  through no symbolic link; otherwise nothing is kept, a line says why if
  it is there, and COMMAND still runs, but cannot read it. FILE is
  absolute, with no empty, `.` or `..` part.
  Started as root, guard-session asks guardd-linux, at its control socket
  /run/guard-linux/control.sock, to open a CI step's session at the PID
  namespace's first process before that process does anything, so that to
  guardd-linux every process COMMAND starts is in a session, refused the
  job's credential files and every closed folder but for each FILE given
  with --readable; once COMMAND has ended it says, by rule and count, what
  guardd-linux refused the session, and prints each refusal guardd-linux
  names, at most 16, on standard output as a workflow command, an error in
  enforce mode and a warning in observe mode, its program and path made
  visible and escaped; and if guardd-linux, in enforce mode, cannot give
  that, a COMMAND that succeeded ends with 125. guardd-linux not
  answering, or refusing, is a measure missing.
  --on-block fail, the default, makes a COMMAND that succeeded end with 125
  if guardd-linux, in enforce mode, refused the session anything, as the
  action's on-block input does by default; tell only tells.
  --allow-agents tells guardd-linux, as the session is opened, that the
  workflow allows its steps to start a coding agent; without it, a start of
  one by the session's own processes is refused (R-012), and guard-session
  says how to allow it. A script's session inside the step is refused one
  whatever this says.
  Where GITHUB_ENV, GITHUB_PATH, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY or
  GITHUB_ARTIFACTS names a file, COMMAND gets a private one in its place,
  and a private folder for RUNNER_TEMP. Once COMMAND has ended, what it
  wrote is added to the real files and named on standard error, the
  declarations in GITHUB_ARTIFACTS by count, and the private folder
  removed. An entry for LD_PRELOAD, LD_LIBRARY_PATH or LD_AUDIT, one for
  NODE_OPTIONS, NODE_COMPILE_CACHE, OPENSSL_CONF, OPENSSL_CONF_INCLUDE,
  OPENSSL_MODULES, OPENSSL_ENGINES, GCONV_PATH, BASH_ENV, SHELLOPTS, PS4 or
  a name that begins with BASH_FUNC_, by which later steps' programs load
  other code, a
  GITHUB_ENV entry for npm_lifecycle_event or a package marker variable,
  by which Guard knows a package's script, a line in
  neither of GitHub's forms and all after it, a line of GITHUB_ARTIFACTS
  that holds a control character, a file over 16 MiB or of more than
  1,000,000 lines and a GITHUB_ARTIFACTS over 1 MiB are not forwarded;
  each is named, and if
  COMMAND succeeded, guard-session then exits 125. So is a GITHUB_ARTIFACTS
  declaration of a file below a FOLDER --closed or --observed names, by
  its path or the file it leads to, judged as the job's account following
  no symbolic link out of its folder, and one that cannot be judged so,
  each named by its line, while guardd-linux is in enforce mode; in
  observe mode each is forwarded and told. A name kept back while
  guardd-linux is in observe mode is told, and fails nothing.
  A measure that cannot be applied is named on standard error, one line
  each, and COMMAND is not run, unless --allow-missing is given.
  SIGTERM, SIGINT and SIGHUP that guard-session receives are passed on to
  COMMAND, so it can clean up; if COMMAND has not ended 10 s after the
  first, every process in the session is ended with SIGKILL.
  The exit status is COMMAND's, or 128 plus the number of the signal that
  ended it; 125 if guard-session failed or refused, 126 if COMMAND could not
  be run, 127 if it was not found. COMMAND may exit 125, 126 or 127 of its
  own, which passes back unchanged; guard-session's own failure always
  comes with a line on standard error that starts \"guard-session: not
  run:\" or, once COMMAND has run, \"guard-session: failed:\".";

/// What to run, and how.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Names to remove besides those the patterns match, as the workflow
    /// lists the secrets it mapped.
    pub secrets: Vec<String>,
    /// Names to keep though they look like secrets.
    pub keep: Vec<String>,
    /// The account to run the command as, by name or number, when started
    /// as root.
    pub user: Option<String>,
    /// The only places the command may read below, if any are given.
    pub read: Vec<PathBuf>,
    /// Folders hidden from the session, each once.
    pub closed: Vec<PathBuf>,
    /// Files kept readable below a hidden folder, each once.
    pub readable: Vec<PathBuf>,
    /// Folders closed to sessions but not hidden, as in observe mode, each
    /// once: an artifact declaration below one is judged as for `closed`.
    pub observed: Vec<PathBuf>,
    /// Folders the session may read and never change, each once.
    pub read_only: Vec<PathBuf>,
    /// Folders in one of those that it may change all the same.
    pub writable: Vec<PathBuf>,
    /// Run even when a measure cannot be applied, saying which.
    pub allow_missing: bool,
    /// What a refusal in enforce mode does to a step that succeeded.
    pub on_block: OnBlock,
    /// The workflow allows the session to start a coding agent.
    pub allow_agents: bool,
    /// The job's account as guardd-linux gives it, `UID:GID` from the
    /// account socket's peer: guardd-linux's alone to give, so taken only
    /// when it is guard-session's parent (`linux.rs`).
    pub from_guardd: Option<(u32, u32)>,
    /// The command and its arguments; never empty.
    pub command: Vec<OsString>,
}

/// A job's record in guardd-linux, which the runner's hooks open and end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    Started,
    Completed,
}

/// What a refusal does to a step that succeeded, as the action's `on-block`
/// input says: fail by default, as the input's default is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnBlock {
    /// Tell each refusal, and leave the step's status as it is.
    Tell,
    /// Tell each, and in enforce mode fail a step that succeeded.
    #[default]
    Fail,
}

// Parsed once a run, so the options' size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Options),
    Help,
    Job(Job),
}

pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Parsed, String> {
    let mut o = Options::default();
    let mut on_block = None;
    let mut it = args.into_iter().peekable();
    // A hook's request stands alone.
    if let Some(job) = it.peek().and_then(|a| match a.to_str() {
        Some("--job-started") => Some(Job::Started),
        Some("--job-completed") => Some(Job::Completed),
        _ => None,
    }) {
        it.next();
        if it.next().is_some() {
            return Err("--job-started and --job-completed take nothing else".into());
        }
        return Ok(Parsed::Job(job));
    }
    while let Some(arg) = it.next() {
        let Some(word) = arg.to_str() else {
            // Not UTF-8, so not an option: the command starts here.
            o.command.push(arg);
            break;
        };
        match word {
            "--" => break,
            "-h" | "--help" => return Ok(Parsed::Help),
            "--job-started" | "--job-completed" => return Err(format!("{word} takes nothing else")),
            "--from-guardd" => {
                let v = value(&mut it, "--from-guardd")?;
                let account = v.split_once(':').and_then(|(u, g)| Some((number(u)?, number(g)?)));
                let Some(account) = account else {
                    return Err(format!("--from-guardd takes UID:GID, not {v:?}"));
                };
                if o.from_guardd.replace(account).is_some() {
                    return Err("--from-guardd may be given once".into());
                }
            }
            "--secret" => o.secrets.push(name(&mut it, "--secret")?),
            "--keep" => o.keep.push(name(&mut it, "--keep")?),
            "--user" => {
                let u = value(&mut it, "--user")?;
                if u.is_empty() {
                    return Err("--user needs an account".into());
                }
                if o.user.replace(u).is_some() {
                    return Err("--user may be given once".into());
                }
            }
            "--read" => {
                let p = PathBuf::from(it.next().ok_or("--read needs a path")?);
                if !p.is_absolute() {
                    return Err(format!("--read needs an absolute path, not {:?}", p.display().to_string()));
                }
                o.read.push(p);
            }
            "--closed" => {
                let p = closed(&it.next().ok_or("--closed needs a folder")?)?;
                if !o.closed.contains(&p) {
                    o.closed.push(p);
                }
            }
            "--observed" => {
                let p = closed(&it.next().ok_or("--observed needs a folder")?).map_err(|e| e.replacen("--closed", "--observed", 1))?;
                if !o.observed.contains(&p) {
                    o.observed.push(p);
                }
            }
            "--read-only" => {
                let p = closed(&it.next().ok_or("--read-only needs a folder")?).map_err(|e| e.replacen("--closed", "--read-only", 1))?;
                if !o.read_only.contains(&p) {
                    o.read_only.push(p);
                }
            }
            "--writable" => {
                let p = closed(&it.next().ok_or("--writable needs a folder")?).map_err(|e| e.replacen("--closed", "--writable", 1))?;
                if !o.writable.contains(&p) {
                    o.writable.push(p);
                }
            }
            "--readable" => {
                let p = readable(&it.next().ok_or("--readable needs a file")?)?;
                if !o.readable.contains(&p) {
                    o.readable.push(p);
                }
            }
            "--allow-missing" => o.allow_missing = true,
            "--allow-agents" => o.allow_agents = true,
            "--on-block" => {
                let v = match value(&mut it, "--on-block")?.as_str() {
                    "fail" => OnBlock::Fail,
                    "tell" => OnBlock::Tell,
                    other => return Err(format!("--on-block is fail or tell, not {other:?}")),
                };
                if on_block.replace(v).is_some() {
                    return Err("--on-block may be given once".into());
                }
            }
            w if w.starts_with('-') => return Err(format!("unknown option {w:?}; put -- before a command that starts with '-'")),
            _ => {
                o.command.push(arg);
                break;
            }
        }
    }
    o.command.extend(it);
    o.on_block = on_block.unwrap_or_default();
    if o.command.is_empty() {
        return Err("no command to run".into());
    }
    if let Some(n) = o.secrets.iter().find(|n| o.keep.contains(n)) {
        return Err(format!("{n} is given with both --secret and --keep"));
    }
    // guardd-linux names the account, and every measure is applied or the
    // step does not start.
    if o.from_guardd.is_some() && (o.user.is_some() || o.allow_missing) {
        return Err("--from-guardd is given with neither --user nor --allow-missing".into());
    }
    Ok(Parsed::Run(o))
}

/// A user's or group's number, in decimal.
fn number(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The arguments that give `o` again, `--user`, `--allow-missing` and
/// `--from-guardd` left out: what guard-session sends guardd-linux for a
/// step, and what guardd-linux, once it has read them, gives the
/// guard-session it starts after its own `--from-guardd`. The command
/// always follows `--`, so no word of it is read as an option.
pub fn to_args(o: &Options) -> Vec<OsString> {
    let mut out: Vec<OsString> = Vec::new();
    let mut pair = |flag: &str, v: OsString| {
        out.push(OsString::from(flag));
        out.push(v);
    };
    for n in &o.secrets {
        pair("--secret", n.into());
    }
    for n in &o.keep {
        pair("--keep", n.into());
    }
    for p in &o.read {
        pair("--read", p.clone().into_os_string());
    }
    for p in &o.closed {
        pair("--closed", p.clone().into_os_string());
    }
    for p in &o.readable {
        pair("--readable", p.clone().into_os_string());
    }
    for p in &o.observed {
        pair("--observed", p.clone().into_os_string());
    }
    for p in &o.read_only {
        pair("--read-only", p.clone().into_os_string());
    }
    for p in &o.writable {
        pair("--writable", p.clone().into_os_string());
    }
    if o.on_block == OnBlock::Tell {
        pair("--on-block", "tell".into());
    }
    if o.allow_agents {
        out.push("--allow-agents".into());
    }
    out.push("--".into());
    out.extend(o.command.iter().cloned());
    out
}

/// A folder `--closed` names: absolute, with no empty, `.` or `..` part, a
/// trailing `/` left off, and neither `/`, which would hide everything, nor
/// `/tmp`, which holds the session's own command files.
fn closed(p: &OsStr) -> Result<PathBuf, String> {
    let b = p.as_bytes();
    let b = b.strip_suffix(b"/").unwrap_or(b);
    if !plain(b) || b == b"/tmp" {
        return Err(format!("--closed {:?}: give an absolute path with no empty, `.` or `..` part, other than / and /tmp", p.to_string_lossy()));
    }
    Ok(PathBuf::from(OsStr::from_bytes(b)))
}

/// A file `--readable` names: absolute, with no empty, `.` or `..` part,
/// so no trailing `/` either.
fn readable(p: &OsStr) -> Result<PathBuf, String> {
    if !plain(p.as_bytes()) {
        return Err(format!("--readable {:?}: give an absolute path to a file, with no empty, `.` or `..` part", p.to_string_lossy()));
    }
    Ok(PathBuf::from(p))
}

/// An absolute path of one part or more, none empty, `.` or `..`.
fn plain(b: &[u8]) -> bool {
    b.strip_prefix(b"/").is_some_and(|rest| rest.split(|c| *c == b'/').all(|part| !part.is_empty() && part != b"." && part != b".."))
}

fn value(it: &mut impl Iterator<Item = OsString>, option: &str) -> Result<String, String> {
    it.next().ok_or(format!("{option} needs a value"))?.into_string().map_err(|v| format!("{option} {v:?} is not UTF-8"))
}

/// A variable's name: not empty, and with no `=`.
fn name(it: &mut impl Iterator<Item = OsString>, option: &str) -> Result<String, String> {
    let n = value(it, option)?;
    if n.is_empty() || n.contains('=') {
        return Err(format!("{option} needs a variable's name, not {n:?}"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(words: &[&str]) -> Result<Parsed, String> {
        parse(words.iter().map(OsString::from))
    }

    fn run(words: &[&str]) -> Options {
        match parse_words(words) {
            Ok(Parsed::Run(o)) => o,
            other => panic!("{words:?} gave {other:?}"),
        }
    }

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_shell_template_hands_every_word_after_the_command_to_it() {
        let o = run(&["bash", "--noprofile", "--norc", "-eo", "pipefail", "/tmp/step.sh"]);
        assert_eq!(o.command, os(&["bash", "--noprofile", "--norc", "-eo", "pipefail", "/tmp/step.sh"]));
        assert_eq!(o, Options { command: o.command.clone(), ..Options::default() });
    }

    #[test]
    fn options_come_before_the_command_and_options_after_it_are_its_own() {
        let o = run(&[
            "--secret",
            "SERVICE_CONN",
            "--secret",
            "DEPLOY_KEY",
            "--keep",
            "OPENAI_API_KEY",
            "--user",
            "runner",
            "--read",
            "/usr",
            "--read",
            "/home/runner/work",
            "--allow-missing",
            "env",
            "--secret",
            "X",
            "--allow-missing",
        ]);
        assert_eq!(o.secrets, ["SERVICE_CONN", "DEPLOY_KEY"]);
        assert_eq!(o.keep, ["OPENAI_API_KEY"]);
        assert_eq!(o.user.as_deref(), Some("runner"));
        assert_eq!(o.read, [PathBuf::from("/usr"), PathBuf::from("/home/runner/work")]);
        assert!(o.closed.is_empty());
        assert!(o.allow_missing);
        assert_eq!(o.command, os(&["env", "--secret", "X", "--allow-missing"]));
    }

    /// A workflow allows its steps to start a
    /// coding agent with --allow-agents, which goes to guardd-linux on
    /// either route; without it a step may not.
    #[test]
    fn allow_agents_is_the_workflows_to_give_and_passed_on() {
        let given = parse_words(&["--allow-agents", "--", "claude", "-p", "review"]);
        assert!(given.is_ok(), "{given:?}");
        let o = run(&["--allow-agents", "--", "claude", "-p", "review"]);
        assert!(o.allow_agents);
        assert!(!run(&["claude"]).allow_agents);
        assert!(to_args(&o).contains(&OsString::from("--allow-agents")));
        assert!(!to_args(&run(&["claude"])).contains(&OsString::from("--allow-agents")));
        let again = parse(to_args(&o)).expect("its own words");
        assert_eq!(again, Parsed::Run(o));
    }

    /// --observed names a folder closed to
    /// sessions in observe mode, as --closed does, and is passed on.
    #[test]
    fn observed_folders_are_named_as_closed_ones_are() {
        let o = run(&["--observed", "/w/_temp/", "--observed", "/w/_temp", "--", "true"]);
        assert_eq!(o.observed, [PathBuf::from("/w/_temp")]);
        assert!(o.closed.is_empty());
        assert_eq!(parse(to_args(&o)), Ok(Parsed::Run(o)));
        for bad in [&["--observed", "w/_temp", "true"][..], &["--observed", "/"], &["--observed", "/tmp"], &["--observed"]] {
            assert!(parse_words(bad).is_err(), "{bad:?}");
        }
    }

    /// --read-only names a folder the session may read and never change, is
    /// passed on, and is as --closed is in form.
    #[test]
    fn read_only_folders_are_named_as_closed_ones_are() {
        let o = run(&["--read-only", "/r/externals/", "--read-only", "/r/externals", "--", "true"]);
        assert_eq!(o.read_only, [PathBuf::from("/r/externals")]);
        assert_eq!(parse(to_args(&o)), Ok(Parsed::Run(o)));
        for bad in [&["--read-only", "r/externals", "true"][..], &["--read-only", "/", "true"], &["--read-only", "/tmp", "true"], &["--read-only"]] {
            let e = parse_words(bad).expect_err("refused");
            assert!(e.contains("--read-only"), "{e}");
        }
        let o = run(&["--writable", "/r/_work/", "--writable", "/r/_work", "--", "true"]);
        assert_eq!(o.writable, [PathBuf::from("/r/_work")]);
        assert_eq!(parse(to_args(&o)), Ok(Parsed::Run(o)));
        for bad in [&["--writable", "r/_work", "true"][..], &["--writable", "/", "true"], &["--writable"]] {
            assert!(parse_words(bad).expect_err("refused").contains("--writable"));
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("Each folder above a closed or read-only one that ACCOUNT could rename is held in its place too"), "{usage}");
    }

    #[test]
    fn closed_folders_are_absolute_and_plain_and_each_kept_once() {
        let o = run(&[
            "--closed",
            "/home/runner/work/_temp/",
            "--closed",
            "/home/runner/work/_temp/_runner_file_commands",
            "--closed",
            "/home/runner/work/_temp",
            "--closed",
            "/tmp/x",
            "bash",
            "--closed",
            "/y",
        ]);
        let want = ["/home/runner/work/_temp", "/home/runner/work/_temp/_runner_file_commands", "/tmp/x"];
        assert_eq!(o.closed, want.map(PathBuf::from));
        assert_eq!(o.command, os(&["bash", "--closed", "/y"]));
        for bad in ["/", "//", "/tmp", "/tmp/", "relative/_temp", "/a//b", "/a/./b", "/a/../b", ""] {
            let e = parse_words(&["--closed", bad, "true"]).expect_err(bad);
            assert!(e.contains("other than / and /tmp"), "{bad}: {e}");
        }
        assert!(parse_words(&["--closed"]).expect_err("no folder").contains("needs a folder"));
    }

    #[test]
    fn readable_files_are_absolute_and_plain_and_each_kept_once() {
        let list = "/home/runner/work/_temp/_runner_file_commands/artifacts_list.json";
        let o = run(&["--closed", "/home/runner/work/_temp", "--readable", list, "--readable", list, "--readable", "/x", "cat", "--readable", "/y"]);
        assert_eq!(o.readable, [list, "/x"].map(PathBuf::from));
        assert_eq!(o.command, os(&["cat", "--readable", "/y"]));
        assert!(run(&["true"]).readable.is_empty());
        for bad in ["/", "//", "relative/list.json", "/a//b", "/a/./b", "/a/../b", "/a/b/", ""] {
            let e = parse_words(&["--readable", bad, "true"]).expect_err(bad);
            assert!(e.contains("give an absolute path to a file"), "{bad}: {e}");
        }
        assert!(parse_words(&["--readable"]).expect_err("no file").contains("needs a file"));
    }

    /// `--on-block` takes fail or tell, once; fail when not given, as the
    /// action's input is, and tell passed on
    /// when given, so the account socket's step keeps it.
    #[test]
    fn on_block_is_fail_or_tell_and_fail_by_default() {
        assert_eq!(run(&["true"]).on_block, OnBlock::Fail);
        assert_eq!(run(&["--on-block", "fail", "true"]).on_block, OnBlock::Fail);
        assert_eq!(run(&["--on-block", "tell", "true"]).on_block, OnBlock::Tell);
        for bad in [&["--on-block", "maybe", "true"][..], &["--on-block", "fail", "--on-block", "tell", "true"], &["--on-block"]] {
            assert!(parse_words(bad).is_err(), "{bad:?}");
        }
        let tell = run(&["--on-block", "tell", "true"]);
        assert_eq!(parse(to_args(&tell)), Ok(Parsed::Run(tell)));
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--on-block fail, the default, makes a COMMAND that succeeded end with 125"), "{usage}");
    }

    /// The help says the variables that mark a package's script are not
    /// forwarded to GITHUB_ENV.
    #[test]
    fn the_help_says_a_scripts_markers_are_not_forwarded() {
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("a GITHUB_ENV entry for npm_lifecycle_event or a package marker variable, by which Guard knows a package's script"), "{usage}");
    }

    /// The help says guardd-linux opens the session, and that its silence
    /// is a measure missing.
    #[test]
    fn the_help_says_the_session_is_opened_in_guardd_linux() {
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("asks guardd-linux, at its control socket /run/guard-linux/control.sock, to open a CI step's session"), "{usage}");
        assert!(usage.contains("guardd-linux not answering, or refusing, is a measure missing."), "{usage}");
    }

    /// The help says that only --readable keeps a file below a closed
    /// folder, a step's script among them, and that the command's own
    /// arguments keep nothing.
    #[test]
    fn the_help_says_only_readable_keeps_a_file_below_a_closed_folder() {
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("Only a file given with --readable stays readable below it; COMMAND's own arguments keep nothing."), "{usage}");
        assert!(usage.contains("such as a CI step's script or the list GITHUB_ARTIFACTS_LIST names"), "{usage}");
        assert!(usage.contains("COMMAND still runs, but cannot read it."), "{usage}");
    }

    /// The help says how an account without sudo has its session made, and
    /// that a step's paths are opened as the account.
    #[test]
    fn the_help_says_how_an_account_without_sudo_has_its_session_made() {
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("asks guardd-linux, at its account socket /run/guard-linux-account/account.sock where that is offered, to make the session as root, run as this account alone, with every measure and no --allow-missing"), "{usage}");
        assert!(usage.contains("is opened as the job's account, never as root"), "{usage}");
        assert!(usage.contains("guard-session --job-started | --job-completed"), "{usage}");
    }

    /// guardd-linux gives the account as UID:GID, once, and never with
    /// --user or --allow-missing.
    #[test]
    fn from_guardd_is_uid_and_gid_and_never_with_user_or_allow_missing() {
        assert_eq!(run(&["--from-guardd", "1001:118", "--", "true"]).from_guardd, Some((1001, 118)));
        assert_eq!(run(&["true"]).from_guardd, None);
        for bad in [
            &["--from-guardd", "1001", "true"][..],
            &["--from-guardd", "x:1", "true"],
            &["--from-guardd", "1:-1", "true"],
            &["--from-guardd", ":1", "true"],
            &["--from-guardd", "99999999999:1", "true"],
            &["--from-guardd", "1:1", "--from-guardd", "1:1", "true"],
            &["--from-guardd", "1:1", "--user", "runner", "true"],
            &["--from-guardd", "1:1", "--allow-missing", "true"],
        ] {
            assert!(parse_words(bad).is_err(), "{bad:?}");
        }
    }

    /// A hook's request stands alone.
    #[test]
    fn a_hooks_request_stands_alone() {
        assert_eq!(parse_words(&["--job-started"]), Ok(Parsed::Job(Job::Started)));
        assert_eq!(parse_words(&["--job-completed"]), Ok(Parsed::Job(Job::Completed)));
        assert!(parse_words(&["--job-started", "true"]).is_err());
        assert!(parse_words(&["--secret", "X", "--job-started"]).is_err());
        assert_eq!(run(&["true", "--job-started"]).command, os(&["true", "--job-started"]));
    }

    /// The arguments sent for a step give the same options back, but for
    /// --user, --allow-missing and --from-guardd, which guardd-linux alone
    /// decides; a command that starts with a dash stays the command.
    #[test]
    fn to_args_gives_the_options_back_without_the_account_or_allow_missing() {
        use std::os::unix::ffi::OsStringExt;
        let o = run(&[
            "--secret", "S", "--keep", "K", "--read", "/usr", "--closed", "/w/_temp", "--readable", "/w/_temp/s.sh", "--on-block", "fail", "--user",
            "runner", "--allow-missing", "--", "-dash", "--secret",
        ]);
        let again = run(&to_args(&o).iter().map(|a| a.to_str().unwrap()).collect::<Vec<_>>());
        assert_eq!(again, Options { user: None, allow_missing: false, ..o.clone() });
        assert_eq!(to_args(&run(&["true"])), os(&["--", "true"]));
        let odd = OsString::from_vec(vec![b'/', 0xff]);
        let o = match parse([OsString::from("--"), odd.clone()]) {
            Ok(Parsed::Run(o)) => o,
            other => panic!("{other:?}"),
        };
        assert_eq!(to_args(&o), vec![OsString::from("--"), odd]);
    }

    #[test]
    fn a_double_dash_ends_the_options_even_before_a_dash_word() {
        let o = run(&["--allow-missing", "--", "-weird", "--help"]);
        assert_eq!(o.command, os(&["-weird", "--help"]));
        assert!(o.allow_missing);
    }

    #[test]
    fn help_is_asked_for_only_before_the_command() {
        assert_eq!(parse_words(&["--help"]), Ok(Parsed::Help));
        assert_eq!(parse_words(&["-h", "true"]), Ok(Parsed::Help));
        assert_eq!(run(&["true", "--help"]).command, os(&["true", "--help"]));
    }

    #[test]
    fn mistakes_are_refused_with_a_reason() {
        for (words, why) in [
            (&[][..], "no command"),
            (&["--allow-missing"][..], "no command"),
            (&["--"][..], "no command"),
            (&["--secret"][..], "needs a value"),
            (&["--secret", "", "true"][..], "variable's name"),
            (&["--keep", "A=B", "true"][..], "variable's name"),
            (&["--user", "", "true"][..], "needs an account"),
            (&["--user", "a", "--user", "b", "true"][..], "once"),
            (&["--read", "relative/path", "true"][..], "absolute path"),
            (&["--read"][..], "needs a path"),
            (&["--seecret", "X", "true"][..], "unknown option"),
            (&["--secret", "X", "--keep", "X", "true"][..], "both --secret and --keep"),
        ] {
            let e = parse_words(words).expect_err(&format!("{words:?} should be refused"));
            assert!(e.contains(why), "{words:?}: {e}");
        }
    }

    #[test]
    fn a_command_whose_name_is_not_utf8_is_still_run() {
        use std::os::unix::ffi::OsStringExt;
        let odd = OsString::from_vec(vec![b'x', 0xff]);
        let o = match parse([OsString::from("--allow-missing"), odd.clone(), OsString::from("a")]) {
            Ok(Parsed::Run(o)) => o,
            other => panic!("{other:?}"),
        };
        assert_eq!(o.command, vec![odd, OsString::from("a")]);
    }
}
