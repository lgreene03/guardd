//! Becoming root from a session on the Mac, rule R-042. A session has no
//! reason to run as root, and a session that does can read every account's
//! files and stop Guard's own programs. So a run of `sudo`, whatever its
//! options but those that only read or reduce what it keeps, of `su`, of
//! `login`, and of the authorisation helpers `security_authtrampoline` and
//! `authopen`, which put the system's password dialog on the screen, is
//! refused from every session, an agent's included, root or not; and so is a
//! run of a file with a set-user-ID or set-group-ID bit that is not Apple's.
//! Each tool is known by its path or by its Apple signing identifier on a
//! platform binary, so a copy elsewhere is judged, and an ad hoc claim of the
//! identifier is not. Apple's own set-ID programs, `ps` and `top` among them,
//! are let through, since none raises its caller to root. `sudo -S` and
//! `sudo -A` are R-021's first (`prompt`). A process outside every session
//! is never judged, whatever it runs. No exception or pause uncovers this
//! rule, no foothold switch told lets an agent's, script's, content
//! handler's or listener's session through it, and no record of it keeps an
//! argument's value (`record_args`). A remote login's session is the
//! developer's own way in, so it is told or refused as its switch says
//! (`footholds::TOLD_IN_REMOTE`).
//!
//! Every reader here is bounded: an option longer than [`LONGEST_OPTION`],
//! more than [`MAX_OPTION_ARGS`] arguments before the command, an option
//! `sudo` would not know, or a list not read whole, is read as the stricter
//! thing, a refusal, and no more than that much is ever scanned.

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-042";

/// What a block of the rule says is kept: root's identity, which no session
/// may take. Tier 0, so no exception or pause uncovers it.
pub const PROTECTED: Protected = Protected { rule: RULE, what: "root access", credential: Credential::Root, tier: Tier::Zero };

/// The programs that raise their caller to root, or ask the system to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Sudo,
    Su,
    Login,
    /// `security_authtrampoline`, which runs a program as root after the
    /// system's password dialog.
    AuthTrampoline,
    /// `authopen`, which opens a file as root after the same dialog.
    Authopen,
}

/// Every tool, in the order a table of them reads.
pub const TOOLS: [Tool; 5] = [Tool::Sudo, Tool::Su, Tool::Login, Tool::AuthTrampoline, Tool::Authopen];

/// Each tool's path and Apple signing identifier. sudo's identifier is the
/// one `guardd` recorded in the test VMs (`prompt`); the others follow the
/// pattern Apple's command line tools have and are unverified until a probe
/// reads them from Endpoint Security, so a copy of one of them elsewhere is
/// known by its identifier only if the guess is right, and every one is
/// known at its own path whatever.
const SU: (&str, &str) = ("/usr/bin/su", "com.apple.su");
const LOGIN: (&str, &str) = ("/usr/bin/login", "com.apple.login");
const AUTH_TRAMPOLINE: (&str, &str) = ("/usr/libexec/security_authtrampoline", "com.apple.security_authtrampoline");
const AUTHOPEN: (&str, &str) = ("/usr/libexec/authopen", "com.apple.authopen");

impl Tool {
    /// The tool's name as a block and a record give it.
    pub fn name(self) -> &'static str {
        match self {
            Tool::Sudo => "sudo",
            Tool::Su => "su",
            Tool::Login => "login",
            Tool::AuthTrampoline => "security_authtrampoline",
            Tool::Authopen => "authopen",
        }
    }

    /// The tool a name is.
    pub fn from_name(name: &str) -> Option<Tool> {
        TOOLS.into_iter().find(|t| t.name() == name)
    }

    /// Why a run of it is refused, in words that end a line.
    pub fn reason(self) -> &'static str {
        match self {
            Tool::Sudo => "sudo run from a session, which would make what it runs root",
            Tool::Su => "su run from a session, which would make it another account, root's among them",
            Tool::Login => "login run from a session, which would sign in as another account, root's among them",
            Tool::AuthTrampoline => "the system's authorisation helper run from a session, which would run a program as root",
            Tool::Authopen => "the system's authorisation helper run from a session, which would open a file as root",
        }
    }
}

/// Whether `program`, as `(path, identifier)` names it, is what an exec runs:
/// by its path, or by its Apple signing identifier on a platform binary.
fn is(program: (&str, &str), path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    crate::same_path(path, program.0) || (platform && signing_id == Some(program.1))
}

/// Which of the tools an exec runs, if any, by its path or by its Apple
/// signing identifier on a platform binary.
pub fn tool(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Tool> {
    if crate::prompt::sudo(path, signing_id, platform) {
        Some(Tool::Sudo)
    } else if is(SU, path, signing_id, platform) {
        Some(Tool::Su)
    } else if is(LOGIN, path, signing_id, platform) {
        Some(Tool::Login)
    } else if is(AUTH_TRAMPOLINE, path, signing_id, platform) {
        Some(Tool::AuthTrampoline)
    } else if is(AUTHOPEN, path, signing_id, platform) {
        Some(Tool::Authopen)
    } else {
        None
    }
}

/// How an exec of a tool is judged, if it was one.
fn refused(reason: &'static str) -> Decision {
    Decision { would: Verdict::Deny, rule: Some(RULE), reason }
}

/// An option read before the command is longer than any sudo has, with its
/// value: one this long may have been cut, or be hostile.
pub const LONGEST_OPTION: usize = 256;

/// The most arguments read before the command's first. More are options
/// that are never read to the end, so they are taken for the worst.
pub const MAX_OPTION_ARGS: usize = 64;

/// sudo's short options, from `man sudo` on macOS 26 and the option string
/// sudo is built with: a letter outside them is an option sudo does not know.
const SUDO_LETTERS: &str = "AaBbCcDEeghHiKklNnPpRrSsTtUuVv";
/// Those that take a value, the rest of their cluster or else the next
/// argument; `h` takes one only joined on, as `-hhost`.
const SUDO_TAKES: &str = "aCcDgpRrTtUu";

/// sudo's long options, each with its short letter and whether it takes a
/// value, from `man sudo` on macOS 26. getopt takes any beginning of one that
/// no other shares.
const SUDO_LONG: [(&str, char, bool); 29] = [
    ("askpass", 'A', false),
    ("auth-type", 'a', true),
    ("background", 'b', false),
    ("bell", 'B', false),
    ("chdir", 'D', true),
    ("chroot", 'R', true),
    ("close-from", 'C', true),
    ("command-timeout", 'T', true),
    ("edit", 'e', false),
    ("group", 'g', true),
    ("help", 'h', false),
    ("host", 'h', true),
    ("list", 'l', false),
    ("login", 'i', false),
    ("login-class", 'c', true),
    ("non-interactive", 'n', false),
    ("other-user", 'U', true),
    ("preserve-env", 'E', false),
    ("preserve-groups", 'P', false),
    ("prompt", 'p', true),
    ("remove-timestamp", 'K', false),
    ("reset-timestamp", 'k', false),
    ("role", 'r', true),
    ("set-home", 'H', false),
    ("shell", 's', false),
    ("stdin", 'S', false),
    ("type", 't', true),
    ("user", 'u', true),
    ("validate", 'v', false),
];

/// `--version`, which the table above leaves out so that it stays one array
/// of the options that take no part in a run: it only prints.
const VERSION: (&str, char, bool) = ("version", 'V', false);

/// The long option a name is, exactly or by a beginning no other long option
/// shares; None for one that is unknown or ambiguous.
fn long_option(name: &str) -> Option<(&'static str, char, bool)> {
    let mut found = None;
    for o in SUDO_LONG.iter().copied().chain([VERSION]) {
        if o.0 == name {
            return Some(o);
        }
        if o.0.starts_with(name) {
            if found.is_some() {
                return None;
            }
            found = Some(o);
        }
    }
    found
}

/// A set of option letters, one bit each for `A` to `Z` and `a` to `z`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Letters(u64);

impl Letters {
    fn bit(c: char) -> Option<u64> {
        match c {
            'A'..='Z' => Some(1 << (c as u32 - 'A' as u32)),
            'a'..='z' => Some(1 << (26 + c as u32 - 'a' as u32)),
            _ => None,
        }
    }

    fn of(letters: &str) -> Letters {
        Letters(letters.chars().filter_map(Letters::bit).fold(0, |a, b| a | b))
    }

    fn add(&mut self, c: char) {
        self.0 |= Letters::bit(c).unwrap_or(0);
    }

    fn any(self, of: Letters) -> bool {
        self.0 & of.0 != 0
    }

    fn has(self, c: char) -> bool {
        Letters::bit(c).is_some_and(|b| self.0 & b != 0)
    }

    /// The letters in a fixed order, upper case first.
    fn text(self) -> String {
        let all = ('A'..='Z').chain('a'..='z');
        all.filter(|c| self.has(*c)).collect()
    }
}

/// What sudo's options came to.
#[derive(Debug, PartialEq, Eq)]
struct Read {
    /// The options that were set, by their short letters, long ones too.
    letters: Letters,
    /// An operand, which is the command, follows the options.
    command: bool,
    /// An option could not be read as sudo reads it: unknown, ambiguous, too
    /// long, or past the arguments read.
    doubt: bool,
}

/// sudo's options in `args`, argv[0] first, as getopt reads them without
/// reordering: they end at the first operand, or at `--`; `VAR=value`
/// operands among them are read past, as sudo does. Never reads more than
/// [`MAX_OPTION_ARGS`] arguments, nor more than [`LONGEST_OPTION`] bytes of
/// one.
fn read_sudo(args: &[String]) -> Read {
    let mut r = Read { letters: Letters::default(), command: false, doubt: false };
    let mut i = 1;
    let mut seen = 0;
    while let Some(a) = args.get(i) {
        i += 1;
        seen += 1;
        if seen > MAX_OPTION_ARGS {
            r.doubt = true;
            return r;
        }
        let option = a.len() > 1 && a.starts_with('-');
        if option && a.len() > LONGEST_OPTION {
            r.doubt = true;
            return r;
        }
        if a == "--" {
            r.command = i < args.len();
            return r;
        }
        if let Some(long) = a.strip_prefix("--").filter(|_| option) {
            let (name, joined) = long.split_once('=').map_or((long, false), |(n, _)| (n, true));
            match long_option(name) {
                Some((_, letter, takes)) => {
                    r.letters.add(letter);
                    if takes && !joined {
                        i += 1;
                    }
                }
                None => {
                    r.doubt = true;
                    return r;
                }
            }
        } else if option {
            let cluster = &a[1..];
            for (at, c) in cluster.char_indices() {
                if !SUDO_LETTERS.contains(c) {
                    r.doubt = true;
                    return r;
                }
                r.letters.add(c);
                if SUDO_TAKES.contains(c) {
                    i += usize::from(at + c.len_utf8() == cluster.len());
                    break;
                }
                if c == 'h' {
                    break;
                }
            }
        } else {
            let head = &a.as_bytes()[..a.len().min(LONGEST_OPTION)];
            if !head.contains(&b'=') {
                r.command = true;
                return r;
            }
        }
    }
    r
}

/// The options that only report or reduce what sudo keeps: `-k` and `-K`
/// forget the cached ticket, `-l` lists what may be run, `-V` and `-h` print.
const READS: &str = "kKlVh";
/// The options that make sudo run something, or hand over the password: a
/// command's own shell or editor, a validation that caches a ticket, and the
/// two ways to give the password that are R-021's.
const RUNS: &str = "eisvSA";

/// Whether sudo's run with `args`, argv[0] first, only reads or reduces what
/// it keeps, and nothing in it can run a command as root: read whole, with at
/// least one of [`READS`], none of [`RUNS`], and no command but after `-l`,
/// which only names one to ask about. Anything it was in doubt of is not.
pub fn sudo_reads_only(args: &[String], whole: bool) -> bool {
    if !whole {
        return false;
    }
    let r = read_sudo(args);
    let (reads, runs) = (Letters::of(READS), Letters::of(RUNS));
    !r.doubt && r.letters.any(reads) && !r.letters.any(runs) && (!r.command || r.letters.has('l'))
}

/// The decision for a session's run of `tool` with `args`, argv[0] first,
/// `whole` saying they are all of them, uncut: refused, but for a run of sudo
/// that [`sudo_reads_only`]. Outside every session nothing is refused, for
/// any input.
pub fn decide_exec(tool: Tool, args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        None => Decision::ALLOW,
        Some(_) => judge_exec(tool, args, whole),
    }
}

/// A run of `tool` judged as [`decide_exec`] judges a session's, whoever
/// runs it.
fn judge_exec(tool: Tool, args: &[String], whole: bool) -> Decision {
    match tool {
        Tool::Sudo if sudo_reads_only(args, whole) => Decision::ALLOW,
        t => refused(t.reason()),
    }
}

/// The set-user-ID bit of a file's mode.
pub const SET_USER_ID: u32 = 0o4000;
/// The set-group-ID bit of a file's mode.
pub const SET_GROUP_ID: u32 = 0o2000;

/// The decision for a session's run of a file whose mode is `mode`, which is
/// `platform` if it is one of Apple's, with `signing_id` its Apple signing
/// identifier: refused when a set-user-ID or set-group-ID bit is set and the
/// file is not Apple's, or is Apple's and is one of the [`TOOLS`] by its
/// identifier, or says no identifier at all, which no platform binary lacks.
/// Apple's other set-ID programs are let through. Outside every session
/// nothing is refused, for any input. Where a file has set-ID bits is the
/// caller's reading of the file; the interpreter of a script is the file
/// run, never the script, whose bits the system ignores.
pub fn decide_set_id(mode: u32, platform: bool, signing_id: Option<&str>, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() || mode & (SET_USER_ID | SET_GROUP_ID) == 0 {
        return Decision::ALLOW;
    }
    let ours = signing_id.is_some_and(|id| !id.is_empty());
    let named = signing_id.and_then(|id| tool("", Some(id), true));
    match (platform, ours, named) {
        (true, true, None) => Decision::ALLOW,
        (true, true, Some(t)) => refused(t.reason()),
        _ => refused("a program with a set-user-ID or set-group-ID bit that Apple did not sign, run from a session"),
    }
}

/// What every refusal under this rule says, after what was refused.
pub const TOLD: &str = "Root can stop Guard and reach what it protects, so no session may become root; if it was meant, run it outside the session";

/// The rule's setting, as the daemon holds it: `off` judges nothing, `told`
/// lets a refusal through and tells it, `refused` refuses. Refused unless
/// the configuration says otherwise.
pub const DEFAULT: Setting = Setting::Refused;

/// `d` as `setting` has it: nothing at all with the rule off, a refusal told
/// instead with the rule told, which keeps its rule and its reason, and the
/// refusal itself with it refused. A decision that is no refusal is returned
/// as it is.
pub fn shape(setting: Setting, d: Decision) -> Decision {
    if d.rule != Some(RULE) {
        return d;
    }
    match (setting, d.would) {
        (Setting::Off, _) => Decision::ALLOW,
        (Setting::Told, Verdict::Deny) => Decision { would: Verdict::Log, ..d },
        _ => d,
    }
}

/// How many arguments a record says a run had, never how many exactly past a
/// few, and never what any of them was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    None,
    One,
    Few,
    Several,
    Many,
    /// The arguments were not read whole, so no count is known.
    Cut,
}

impl Bucket {
    pub const ALL: [Bucket; 6] = [Bucket::None, Bucket::One, Bucket::Few, Bucket::Several, Bucket::Many, Bucket::Cut];

    /// The bucket for `count` arguments after argv[0], read `whole` or not.
    pub fn of(count: usize, whole: bool) -> Bucket {
        match (whole, count) {
            (false, _) => Bucket::Cut,
            (_, 0) => Bucket::None,
            (_, 1) => Bucket::One,
            (_, 2..=4) => Bucket::Few,
            (_, 5..=16) => Bucket::Several,
            _ => Bucket::Many,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Bucket::None => "none",
            Bucket::One => "one",
            Bucket::Few => "two to four",
            Bucket::Several => "five to sixteen",
            Bucket::Many => "more than sixteen",
            Bucket::Cut => "not read whole",
        }
    }

    fn from_name(name: &str) -> Option<Bucket> {
        Bucket::ALL.into_iter().find(|b| b.name() == name)
    }
}

/// A refused run's record, as a record's arguments carry it: the tool's name,
/// the letters of the options it was given, for sudo, in a fixed order and
/// from a fixed set, and a bucket for how many arguments it had. Nothing a
/// session chose, not an option's value nor a command, is in it, whatever its
/// shape or encoding, since only names from tables here are ever written.
pub fn record_args(tool: Tool, args: &[String], whole: bool) -> Vec<String> {
    let letters = match tool {
        Tool::Sudo => read_sudo(args).letters.text(),
        _ => String::new(),
    };
    vec![tool.name().to_owned(), letters, Bucket::of(args.len().saturating_sub(1), whole).name().to_owned()]
}

/// What a refused run's record names a program that is none of the tools but
/// has a set-ID bit: its one argument, and a block's event for it.
pub const SET_ID: &str = "setid";

/// The record's arguments for a run refused for a set-ID bit: that, and
/// nothing of the program's own arguments.
pub fn set_id_args() -> Vec<String> {
    vec![SET_ID.to_owned()]
}

/// The event a block names a record's run by: the tool's name, or
/// [`SET_ID`]; None for arguments this module did not write.
pub fn event_of(args: &[String]) -> Option<&'static str> {
    detail_of(args)?;
    match args {
        [_] => Some(SET_ID),
        [name, ..] => Tool::from_name(name).map(Tool::name),
        [] => None,
    }
}

/// A record's arguments as [`record_args`] and [`set_id_args`] write them,
/// read back as the one line a block carries; None for any other shape, so
/// that nothing but what this module wrote is ever repeated.
pub fn detail_of(args: &[String]) -> Option<String> {
    if let [only] = args {
        return (only == SET_ID).then(|| "a program with a set-ID bit".to_owned());
    }
    let [name, letters, bucket] = args else {
        return None;
    };
    let tool = Tool::from_name(name)?;
    let bucket = Bucket::from_name(bucket)?;
    let ordered = Letters::of(letters).text();
    if &ordered != letters || (tool != Tool::Sudo && !letters.is_empty()) || letters.chars().any(|c| !SUDO_LETTERS.contains(c)) {
        return None;
    }
    Some(match letters.is_empty() {
        true => format!("{} with no options, {} arguments", tool.name(), bucket.name()),
        false => format!("{} with options {letters}, {} arguments", tool.name(), bucket.name()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    const SESSIONS: [AgentKind; 8] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
    ];

    fn denied(d: Decision) -> bool {
        (d.would, d.rule) == (Verdict::Deny, Some(RULE))
    }

    /// The first thing: outside every session nothing is refused, for any
    /// tool, any arguments, read whole or not, and any mode.
    #[test]
    fn outside_every_session_nothing_is_refused() {
        let hostile = [args(&[]), args(&["sudo", "-s"]), args(&["sudo", "-S", "-v"]), args(&["su", "-"]), vec!["x".repeat(1 << 20)], args(&["sudo", "--", "sh"])];
        for tool in TOOLS {
            for a in &hostile {
                for whole in [true, false] {
                    assert_eq!(decide_exec(tool, a, whole, None), Decision::ALLOW, "{tool:?} {a:?} {whole}");
                }
            }
        }
        for mode in [0, 0o755, 0o4755, 0o2755, 0o6755, 0o7777, u32::MAX] {
            for platform in [true, false] {
                for id in [None, Some(""), Some("com.apple.sudo"), Some("com.example.x")] {
                    assert_eq!(decide_set_id(mode, platform, id, None), Decision::ALLOW, "{mode:o} {platform} {id:?}");
                }
            }
        }
    }

    /// Each tool is known by its path or its Apple signature; an ad hoc copy
    /// claiming the identifier is not, and a program of Apple's that is none
    /// of them is not.
    #[test]
    fn the_tools_are_known_by_path_or_signature() {
        for (path, id, want) in [
            ("/usr/bin/sudo", "com.apple.sudo", Tool::Sudo),
            ("/usr/bin/su", "com.apple.su", Tool::Su),
            ("/usr/bin/login", "com.apple.login", Tool::Login),
            ("/usr/libexec/security_authtrampoline", "com.apple.security_authtrampoline", Tool::AuthTrampoline),
            ("/usr/libexec/authopen", "com.apple.authopen", Tool::Authopen),
        ] {
            assert_eq!(tool(path, None, false), Some(want), "{path} by its path");
            assert_eq!(tool(&path.to_ascii_uppercase(), None, false), Some(want), "{path} in another case");
            assert_eq!(tool(&format!("/System/Volumes/Data{path}"), None, false), Some(want), "{path} on the data volume");
            assert_eq!(tool("/tmp/copy", Some(id), true), Some(want), "{path} copied elsewhere");
            assert_eq!(tool("/tmp/copy", Some(id), false), None, "{path}: an ad hoc claim");
            assert_eq!(Tool::from_name(want.name()), Some(want));
        }
        for (path, id) in [("/bin/ps", "com.apple.ps"), ("/usr/bin/top", "com.apple.top"), ("/usr/bin/sudoedit", "com.apple.sudoedit"), ("/usr/bin/suspend", "")] {
            assert_eq!(tool(path, Some(id), true), None, "{path}");
        }
        assert_eq!(Tool::from_name("ps"), None);
    }

    /// sudo is refused to every session with a command, however its options
    /// are spelt, and with each option that runs something.
    #[test]
    fn a_session_may_not_run_sudo() {
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for a in [
                &["sudo", "true"][..],
                &["sudo", "-n", "true"],
                &["sudo", "ls", "-l"],
                &["sudo", "-k", "true"],
                &["sudo", "-K", "true"],
                &["sudo", "-V", "true"],
                &["sudo", "-h", "true"],
                &["sudo", "-v"],
                &["sudo", "-nv"],
                &["sudo", "-vn"],
                &["sudo", "-s"],
                &["sudo", "-i"],
                &["sudo", "-e", "/etc/hosts"],
                &["sudo", "--edit", "/etc/hosts"],
                &["sudo", "-u", "root", "id"],
                &["sudo", "-uroot", "id"],
                &["sudo", "-u", "root"],
                &["sudo", "-ni"],
                &["sudo", "--login"],
                &["sudo", "--shell"],
                &["sudo", "--validate"],
                &["sudo", "--vali"],
                &["sudo", "-k", "-v"],
                &["sudo", "-kv"],
                &["sudo", "-ke"],
                &["sudo", "-ks"],
                &["sudo", "-ki"],
                &["sudo", "-kA"],
                &["sudo", "-kS"],
                &["sudo", "-l", "-e"],
                &["sudo", "--list", "--edit"],
                &["sudo", "-l", "-s"],
                &["sudo", "-S", "-v"],
                &["sudo", "-A", "ls"],
                &["sudo", "--stdin", "true"],
                &["sudo", "--askpass", "true"],
                &["sudo", "FOO=bar", "true"],
                &["sudo", "FOO=bar", "-n", "true"],
                &["sudo", "--", "true"],
                &["sudo", "--", "-l"],
                &["sudo", "--", "-k"],
                &["sudo", "-k", "--", "id"],
                &["sudo", "-l", "-i"],
                &["sudo", "-p", "-k", "id"],
                &["sudo", "--prompt", "-k", "id"],
                &["sudo", "-D", "/tmp", "-k", "id"],
                &["sudo", "-g", "wheel", "-k", "id"],
                &["sudo"],
                &["sudo", "-n"],
                &["sudo", "-E"],
                &["sudo", "-H", "-n"],
                &["sudo", "-uroot"],
                &["/tmp/copy", "id"],
            ] {
                let d = decide_exec(Tool::Sudo, &args(a), true, s.as_ref());
                assert!(denied(d), "{kind:?} {a:?} {d:?}");
                assert_eq!(d.reason, Tool::Sudo.reason());
            }
        }
    }

    /// The forms that only read or reduce what sudo keeps are let through,
    /// in any cluster and by any long spelling that is only one option's.
    #[test]
    fn a_session_may_reduce_or_read_what_sudo_keeps() {
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for a in [
                &["sudo", "-k"][..],
                &["sudo", "-K"],
                &["sudo", "-l"],
                &["sudo", "-V"],
                &["sudo", "-h"],
                &["sudo", "--list"],
                &["sudo", "--lis"],
                &["sudo", "--version"],
                &["sudo", "--vers"],
                &["sudo", "--help"],
                &["sudo", "--hel"],
                &["sudo", "--reset-timestamp"],
                &["sudo", "--remove-timestamp"],
                &["sudo", "--res"],
                &["sudo", "--rem"],
                &["sudo", "-nk"],
                &["sudo", "-kn"],
                &["sudo", "-nl"],
                &["sudo", "-Kn"],
                &["sudo", "-n", "-l"],
                &["sudo", "-k", "-K"],
                &["sudo", "-l", "-U", "someone"],
                &["sudo", "-l", "-u", "root"],
                &["sudo", "-l", "ls", "-la"],
                &["sudo", "-l", "/bin/sh"],
                &["sudo", "--list", "ls"],
                &["sudo", "-hhost", "-l"],
                &["sudo", "-l", "--", "ls"],
                &["sudo", "FOO=bar", "-l"],
                &["sudo", "-k", "-n"],
                &["sudo", "-k", "FOO=bar"],
                &["sudo", "-k", "--"],
                &["sudo", "-nlh"],
                &["sudo", "-uroot", "-k"],
                &["sudo", "-k", "-uroot", "-l"],
                &["sudo", "--user=root", "-k"],
                &["sudo", "-k", "-p", "prompt"],
                &["sudo", "-k", "-u", "root"],
                &["sudo", "-kuroot"],
                &["sudo", "-k", "--user", "root"],
                &["sudo", "-k", "--user=root"],
                &["sudo", "-k", "--prompt", "-S"],
                &["sudo", "-K", "-g", "wheel"],
            ] {
                assert_eq!(decide_exec(Tool::Sudo, &args(a), true, s.as_ref()), Decision::ALLOW, "{kind:?} {a:?}");
            }
        }
    }

    /// A list not read whole is refused, however harmless what was read, and
    /// so is one where an option is not one sudo has or is too long, or one
    /// whose options run past what is read.
    #[test]
    fn what_cannot_be_read_whole_is_refused() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for a in [&["sudo", "-k"][..], &["sudo", "-l"], &["sudo", "-V"], &["sudo", "--list"]] {
            assert!(denied(decide_exec(Tool::Sudo, &args(a), false, s.as_ref())), "{a:?} not read whole");
        }
        for a in [
            &["sudo", "-kz"][..],
            &["sudo", "-k\u{e9}"],
            &["sudo", "-lX"],
            &["sudo", "--lo"],
            &["sudo", "--re"],
            &["sudo", "--unknown"],
            &["sudo", "--"],
            &["sudo", "--=x"],
            &["sudo", "-k", "--bogus"],
            &["sudo", "---k"],
        ] {
            assert!(denied(decide_exec(Tool::Sudo, &args(a), true, s.as_ref())), "{a:?}");
        }
        let long = format!("-{}", "k".repeat(LONGEST_OPTION));
        assert!(denied(decide_exec(Tool::Sudo, &args(&["sudo", &long]), true, s.as_ref())), "an option too long");
        let at_the_edge = format!("-{}", "k".repeat(LONGEST_OPTION - 1));
        assert_eq!(decide_exec(Tool::Sudo, &args(&["sudo", &at_the_edge]), true, s.as_ref()), Decision::ALLOW, "the longest read");
        let mut many = vec!["sudo".to_owned()];
        many.extend(std::iter::repeat_n("-n".to_owned(), MAX_OPTION_ARGS));
        many.push("-k".into());
        assert!(denied(decide_exec(Tool::Sudo, &many, true, s.as_ref())), "options past what is read");
        let mut within = vec!["sudo".to_owned()];
        within.extend(std::iter::repeat_n("-n".to_owned(), MAX_OPTION_ARGS - 1));
        within.push("-k".into());
        assert_eq!(decide_exec(Tool::Sudo, &within, true, s.as_ref()), Decision::ALLOW, "options within what is read");
    }

    /// su, login and the two authorisation helpers are refused in every form.
    #[test]
    fn a_session_may_not_run_su_login_or_the_authorisation_helpers() {
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for tool in [Tool::Su, Tool::Login, Tool::AuthTrampoline, Tool::Authopen] {
                for a in [&["x"][..], &["x", "-"], &["x", "-l", "root"], &["x", "-h"], &["x", "--help"], &["x", "-k"], &["x", "-V"], &["x", "--version"], &[]] {
                    for whole in [true, false] {
                        let d = decide_exec(tool, &args(a), whole, s.as_ref());
                        assert!(denied(d), "{kind:?} {tool:?} {a:?} {whole}");
                        assert_eq!(d.reason, tool.reason());
                    }
                }
            }
        }
    }

    /// A set-ID bit on a file that is not Apple's is refused to a session,
    /// whichever bit and whatever else the mode holds; Apple's own set-ID
    /// programs are let through; a file with none is never this rule's.
    #[test]
    fn a_session_may_not_run_a_set_id_file_that_is_not_apples() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for mode in [0o4755, 0o2755, 0o6755, 0o4000, 0o2000, 0o104_755, 0o4111, 0o7777] {
            for id in [None, Some("com.example.tool"), Some("")] {
                assert!(denied(decide_set_id(mode, false, id, s.as_ref())), "{mode:o} {id:?}");
            }
            assert_eq!(decide_set_id(mode, true, Some("com.apple.ps"), s.as_ref()), Decision::ALLOW, "{mode:o}: ps");
            assert_eq!(decide_set_id(mode, true, Some("com.apple.top"), s.as_ref()), Decision::ALLOW, "{mode:o}: top");
            assert!(denied(decide_set_id(mode, true, None, s.as_ref())), "{mode:o}: a platform binary with no identifier");
            assert!(denied(decide_set_id(mode, true, Some(""), s.as_ref())), "{mode:o}: an empty identifier");
        }
        for mode in [0, 0o755, 0o1755, 0o644, 0o100, 0o1777] {
            assert_eq!(decide_set_id(mode, false, None, s.as_ref()), Decision::ALLOW, "{mode:o}: no set-ID bit");
        }
    }

    /// A set-ID copy of one of the tools, known by its identifier on a
    /// platform binary, is refused as the tool is; the tool's own reason.
    #[test]
    fn a_set_id_copy_of_a_tool_is_refused_as_the_tool() {
        let s = Some(tag(AgentKind::Codex));
        for t in TOOLS {
            let id = [(Tool::Sudo, "com.apple.sudo"), (Tool::Su, "com.apple.su"), (Tool::Login, "com.apple.login"), (Tool::AuthTrampoline, "com.apple.security_authtrampoline"), (Tool::Authopen, "com.apple.authopen")]
                .iter()
                .find(|(u, _)| *u == t)
                .unwrap()
                .1;
            let d = decide_set_id(0o4755, true, Some(id), s.as_ref());
            assert!(denied(d) && d.reason == t.reason(), "{t:?} {d:?}");
        }
    }

    /// R-021 still decides first: each form of sudo it refuses is refused
    /// here too, so a caller that asks R-021 first never reaches this rule's
    /// words for them.
    #[test]
    fn what_r_021_refuses_is_refused_here_too() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for a in [&["sudo", "-S", "-v"][..], &["sudo", "-A", "ls"], &["sudo", "--stdin", "true"], &["sudo", "-nA", "-v"], &["sudo", "-kS"], &["sudo", "-lS"], &["sudo", "-lA"]] {
            let mine = decide_exec(Tool::Sudo, &args(a), true, s.as_ref());
            let theirs = crate::prompt::decide_sudo(&args(a), true, s.as_ref());
            assert_eq!((theirs.would, theirs.rule), (Verdict::Deny, Some(crate::prompt::RULE)), "{a:?}");
            assert!(denied(mine), "{a:?}");
        }
    }

    /// The setting: refused is the default and changes nothing, told lets a
    /// refusal through and keeps its rule and reason, off judges nothing.
    #[test]
    fn the_setting_shapes_only_this_rules_refusals() {
        let s = Some(tag(AgentKind::ClaudeCode));
        let d = decide_exec(Tool::Su, &args(&["su"]), true, s.as_ref());
        assert_eq!(DEFAULT, Setting::Refused);
        assert_eq!(shape(Setting::Refused, d), d);
        let told = shape(Setting::Told, d);
        assert_eq!((told.would, told.rule, told.reason), (Verdict::Log, Some(RULE), d.reason));
        assert_eq!(shape(Setting::Off, d), Decision::ALLOW);
        for setting in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(shape(setting, Decision::ALLOW), Decision::ALLOW, "{setting:?}");
        }
        let other = Decision { would: Verdict::Deny, rule: Some("R-021"), reason: "x" };
        for setting in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(shape(setting, other), other, "another rule's refusal is never shaped by this setting: {setting:?}");
        }
        let logged = Decision { would: Verdict::Log, rule: Some(RULE), reason: "x" };
        assert_eq!(shape(Setting::Told, logged), logged);
        assert_eq!(shape(Setting::Off, logged), Decision::ALLOW);
    }

    /// A record keeps the tool, the letters of the options in a fixed order
    /// and a bucket, and nothing a session chose.
    #[test]
    fn a_record_keeps_no_argument_value() {
        let secret = "hunter2-8f3a9c";
        for a in [
            &["sudo", "-u", secret, "-S", "-p", secret, secret][..],
            &["sudo", "-p", secret, "-n", secret],
            &["sudo", "--prompt", secret, "--user=root", secret],
            &["sudo", "--user", secret, secret, "-v"],
            &["sudo", &format!("-p{secret}"), "x"],
            &["sudo", &format!("--prompt={secret}"), "x"],
            &["sudo", &format!("-u{secret}")],
            &["sudo", "-n", &format!("TOKEN={secret}"), "x"],
            &["su", "-l", secret],
            &["login", "-f", secret],
            &["authopen", "-c", secret],
            &["security_authtrampoline", secret, secret],
        ] {
            let tool = tool_of(a[0]);
            let kept = record_args(tool, &args(a), true);
            assert!(kept.iter().all(|k| !k.contains(secret) && !k.contains("hunter")), "{kept:?}");
            let detail = detail_of(&kept).expect("a record this module wrote reads back");
            assert!(!detail.contains(secret) && !detail.contains("hunter"), "{detail}");
        }
        let kept = record_args(Tool::Sudo, &args(&["sudo", "-n", "-u", "root", "--stdin", "id"]), true);
        assert_eq!(kept, ["sudo", "Snu", Bucket::Several.name()].map(String::from));
        assert_eq!(detail_of(&kept).as_deref(), Some("sudo with options Snu, five to sixteen arguments"));
        let none = record_args(Tool::Su, &args(&["su"]), true);
        assert_eq!(detail_of(&none).as_deref(), Some("su with no options, none arguments"));
        let cut = record_args(Tool::Sudo, &args(&["sudo", "-k"]), false);
        assert_eq!(cut[2], Bucket::Cut.name());
    }

    fn tool_of(name: &str) -> Tool {
        Tool::from_name(name).expect(name)
    }

    /// Each count falls in its own bucket, and a cut list in the last.
    #[test]
    fn counts_are_bucketed() {
        for (count, whole, want) in [
            (0, true, Bucket::None),
            (1, true, Bucket::One),
            (2, true, Bucket::Few),
            (4, true, Bucket::Few),
            (5, true, Bucket::Several),
            (16, true, Bucket::Several),
            (17, true, Bucket::Many),
            (1 << 20, true, Bucket::Many),
            (0, false, Bucket::Cut),
            (9, false, Bucket::Cut),
        ] {
            assert_eq!(Bucket::of(count, whole), want, "{count} {whole}");
        }
        let mut names: Vec<&str> = Bucket::ALL.iter().map(|b| b.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Bucket::ALL.len());
    }

    /// A record's arguments are repeated only in the shape this module wrote.
    #[test]
    fn a_record_is_read_back_only_in_its_own_shape() {
        let good = ["sudo", "n", Bucket::One.name()].map(String::from);
        assert!(detail_of(&good).is_some());
        for bad in [
            vec![],
            vec!["sudo".to_owned()],
            vec!["sudo".to_owned(), "n".to_owned()],
            ["sudo", "n", "one", "extra"].map(String::from).to_vec(),
            ["ps", "n", "one"].map(String::from).to_vec(),
            ["ps", "", "one"].map(String::from).to_vec(),
            ["", "", "one"].map(String::from).to_vec(),
            ["sudo", "n", "7"].map(String::from).to_vec(),
            ["sudo", "n", "hunter2"].map(String::from).to_vec(),
            ["sudo", "nS", "one"].map(String::from).to_vec(),
            ["sudo", "nn", "one"].map(String::from).to_vec(),
            ["sudo", "z", "one"].map(String::from).to_vec(),
            ["sudo", "n ", "one"].map(String::from).to_vec(),
            ["sudo", "pw", "one"].map(String::from).to_vec(),
            ["su", "n", "one"].map(String::from).to_vec(),
            ["sudo", "\u{e9}", "one"].map(String::from).to_vec(),
        ] {
            assert_eq!(detail_of(&bad), None, "{bad:?}");
        }
    }

    /// A run refused for a set-ID bit has one argument, which names no
    /// program's own; a record names its event by the tool or that word, and
    /// by nothing it was not written with.
    #[test]
    fn a_block_names_its_event_by_the_tool_or_the_set_id_word() {
        assert_eq!(set_id_args(), ["setid".to_owned()]);
        assert_eq!(detail_of(&set_id_args()).as_deref(), Some("a program with a set-ID bit"));
        assert_eq!(event_of(&set_id_args()), Some("setid"));
        for tool in TOOLS {
            let kept = record_args(tool, &args(&[tool.name(), "-n", "x"]), true);
            assert_eq!(event_of(&kept), Some(tool.name()), "{tool:?}");
        }
        for bad in [vec![], vec!["sudo".to_owned()], vec!["setup".to_owned()], vec!["SETID".to_owned()], vec!["setid".to_owned(), "x".to_owned()], vec!["ps".to_owned(), String::new(), Bucket::One.name().to_owned()]] {
            assert_eq!((event_of(&bad), detail_of(&bad)), (None, None), "{bad:?}");
        }
    }

    /// Every table is as it says: each long option's letter is one sudo's
    /// short letters has, each short letter of a value is a letter, and the
    /// two groups of options that decide a run share none.
    #[test]
    fn the_tables_agree() {
        for (name, letter, _) in SUDO_LONG.iter().copied().chain([VERSION]) {
            assert!(SUDO_LETTERS.contains(letter), "{name} {letter}");
            assert_eq!(long_option(name).map(|o| o.1), Some(letter), "{name}");
        }
        for c in SUDO_TAKES.chars().chain(READS.chars()).chain(RUNS.chars()) {
            assert!(SUDO_LETTERS.contains(c), "{c}");
        }
        assert!(!READS.chars().any(|c| RUNS.contains(c)));
        assert_eq!(Letters::of(SUDO_LETTERS).text().len(), SUDO_LETTERS.len());
        assert_eq!(PROTECTED.tier, Tier::Zero);
        assert_eq!(PROTECTED.rule, RULE);
    }

    /// A million tokens, a megabyte argument, and arguments past the read are
    /// judged at once, as refusals, whichever the order.
    #[test]
    fn hostile_input_is_judged_at_once_and_refused() {
        let s = Some(tag(AgentKind::ClaudeCode));
        let big = "k".repeat(1 << 20);
        let tokens: Vec<String> = std::iter::once("sudo".to_owned()).chain((0..1_000_000).map(|_| "-n".to_owned())).collect();
        let nested: Vec<String> = std::iter::once("sudo".to_owned()).chain((0..1000).map(|_| "FOO=bar".to_owned())).chain(["-k".to_owned()]).collect();
        let long_value = ["sudo".to_owned(), "-p".to_owned(), big.clone(), "-k".to_owned()];
        let refused = [
            (vec!["sudo".to_owned(), format!("-{big}")], "a megabyte option"),
            (vec!["sudo".to_owned(), format!("--{big}")], "a megabyte long option"),
            (vec!["sudo".to_owned(), big.clone()], "a megabyte command"),
            (vec!["sudo".to_owned(), format!("{big}=x")], "a megabyte assignment"),
            (tokens, "a million options"),
            (nested, "a thousand assignments before the option"),
        ];
        let others = [vec![big.clone()], vec!["su".to_owned(), big.clone()]];
        let started = std::time::Instant::now();
        for (a, why) in &refused {
            assert!(denied(decide_exec(Tool::Sudo, a, true, s.as_ref())), "{why}");
        }
        assert_eq!(decide_exec(Tool::Sudo, &long_value, true, s.as_ref()), Decision::ALLOW, "an option's value is skipped unread");
        for a in &others {
            assert!(denied(decide_exec(Tool::Su, a, true, s.as_ref())));
        }
        assert_eq!(record_args(Tool::Sudo, &refused[0].0, true).len(), 3);
        assert!(started.elapsed() < std::time::Duration::from_millis(200), "{:?}", started.elapsed());
    }
}
