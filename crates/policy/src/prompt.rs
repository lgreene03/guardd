//! The login password, rule R-021. The documented macOS stealers draw a
//! fake password prompt, by AppleScript, and check what it collected with
//! `dscl -authonly`. No session has a reason to check the login password,
//! so a run of `dscl` asked to, or given no command so that it reads its
//! commands unseen, is refused from every session, as are `sudo` told to
//! read the password from standard input or
//! an askpass program, `security unlock-keychain`, whose password is
//! usually the login password, `security set-keychain-password`, which
//! checks the old one, `security authorize`, which can prompt for a
//! password and check it, and `security` reading its commands unseen.
//! An install or build script may not run `osascript` at all, while any
//! other session's is let through and told under R-018 (`outside`, which
//! knows these programs when a session runs them), unless its script text, in
//! the arguments, draws a window that hides what is typed or asks for
//! administrator privileges, which is refused to every session. These are
//! the forms the documented stealers use and their near variants, not every
//! way a program could check a password. Outside any session nothing here
//! applies. No exception or pause uncovers this rule, and no record keeps
//! these runs' arguments, which can hold the password, but for the script
//! text of that window, which shows the prompt, with a password it carries
//! or an answer it prefills left out.

use model::{AgentTag, Verdict};

use crate::{Code, Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-021";

/// The login password checked with dscl, as a protected thing.
pub const CHECK: Protected = Protected {
    rule: RULE,
    what: "login password check",
    credential: Credential::LoginPassword,
    tier: Tier::Zero,
};

/// AppleScript run from a script's session, which can draw a password
/// prompt, as a protected thing.
pub const PROMPT: Protected = Protected {
    rule: RULE,
    what: "password prompt",
    credential: Credential::LoginPassword,
    tier: Tier::Zero,
};

/// dscl, by path and by its Apple signing identifier, as `codesign -dv`
/// reports it on macOS 26.
const DSCL: (&str, &str) = ("/usr/bin/dscl", "com.apple.dscl");
/// sudo, by path and by its Apple signing identifier, as `guardd` recorded it
/// in the test VMs: `codesign -dv` cannot read the set-user-ID file as a user.
const SUDO: (&str, &str) = ("/usr/bin/sudo", "com.apple.sudo");
/// security, by path and by its Apple signing identifier, as `codesign -dv`
/// reports it on macOS 26.
const SECURITY: (&str, &str) = ("/usr/bin/security", "com.apple.security");

/// Whether an exec runs the program `(path, identifier)` names: by its path,
/// or by its Apple signing identifier on a platform binary, so a copy
/// elsewhere is still known.
fn runs(program: (&str, &str), path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    crate::same_path(path, program.0) || (platform && signing_id == Some(program.1))
}

/// Whether an exec runs dscl.
pub fn dscl(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    runs(DSCL, path, signing_id, platform)
}

/// Whether an exec runs sudo.
pub fn sudo(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    runs(SUDO, path, signing_id, platform)
}

/// Whether an exec runs security.
pub fn security(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    runs(SECURITY, path, signing_id, platform)
}

/// dscl's commands that check a password, from `man dscl` on macOS 26:
/// `authonly`, `auth` with its other name, `su`, and `passwd`, which checks
/// the old password it is given.
const CHECKS: [&str; 4] = ["authonly", "auth", "su", "passwd"];

/// Whether dscl's arguments, argv[0] first, ask it to check a password: one
/// of its [`CHECKS`] commands, with any leading dashes, in any case; `-P`,
/// the password for `-u`'s user, which is checked before any command runs;
/// or `-p`, which prompts for that password. Any argument counts, so no
/// spelling of the options can hide one. `-P` with its value joined on is
/// taken for one too, as whether dscl reads it so is unverified.
fn checks_password(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| {
        let command = a.trim_start_matches('-');
        CHECKS.iter().any(|c| command.eq_ignore_ascii_case(c)) || a.starts_with("-P") || a == "-p"
    })
}

/// Whether dscl's arguments, argv[0] first, give it no command, so that it
/// reads its commands from standard input, where Guard cannot see them: no
/// datasource, or a datasource alone (both shown on macOS 26). Before the
/// datasource every option, known or not, is set aside; after it, the
/// options `man dscl` gives are too, in any case, in case dscl reads them
/// there. `-u` and `-f` take a value; `-P` and `-p` are refused before this
/// is asked.
fn interactive(args: &[String]) -> bool {
    let mut it = args.iter().skip(1).map(|a| a.to_ascii_lowercase());
    let mut datasource = false;
    while let Some(a) = it.next() {
        match a.as_str() {
            "-u" | "-f" => {
                it.next();
            }
            "-p" | "-q" | "-raw" | "-plist" | "-url" => {}
            _ if !datasource && a.starts_with('-') => {}
            _ if datasource => return false,
            _ => datasource = true,
        }
    }
    true
}

const NOT_OURS: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "nothing here applies",
};

/// The decision for a session's run of dscl, with its arguments, argv[0]
/// first. `whole` says `args` are all of them, uncut: one whose arguments
/// were too many or too long to read whole could check a password among
/// those left out, so it is refused, as launchctl's is (`tamper`). One that
/// reads its commands from standard input could check one there.
pub fn decide_dscl(args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        None => NOT_OURS,
        Some(_) => judge_dscl(args, whole),
    }
}

/// dscl's arguments judged as [`decide_dscl`] judges a session's, whoever
/// runs it; the late path, which knows no session, asks this.
pub(crate) fn judge_dscl(args: &[String], whole: bool) -> Decision {
    let reason = if checks_password(args) {
        "the login password checked with dscl from an agent session"
    } else if !whole {
        "dscl with arguments too long to read whole, from an agent session"
    } else if interactive(args) {
        "dscl reading its commands from standard input, from an agent session"
    } else {
        return NOT_OURS;
    };
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    }
}

/// The options a program reads before its first operand, as getopt reads
/// them without reordering: sudo asks for that, and security's BSD getopt
/// never reorders, so options after the command are the command's own.
struct Options<'a> {
    /// Short options, by letter, alone or from a cluster such as `-kS`.
    short: Vec<char>,
    /// Long options, by the name before any `=`, as spelt, abbreviated or not.
    long: Vec<&'a str>,
    /// The index of the first argument after the options, where they were
    /// seen to end, at an operand or after `--`; it may be past the last.
    rest: Option<usize>,
    /// The longest argument read as options, in bytes.
    longest: usize,
}

/// Longer than any option of sudo or security, with its value: an argument
/// read as options this long, among arguments not read whole, may have been
/// cut, with an option hidden in what was cut.
const LONGEST_OPTION: usize = 256;

/// The options in `args`, argv[0] first. A short option in `takes` takes a
/// value, the rest of its cluster or else the next argument, and one in
/// `optional` only the rest of its cluster. A long option in `long_takes`,
/// or any beginning of one, as getopt takes abbreviations, takes a value
/// after `=` or else the next argument. An operand for which `skip` holds
/// is set aside and reading goes on, as sudo does for `VAR=value`.
fn options<'a>(args: &'a [String], takes: &str, optional: &str, long_takes: &[&str], skip: impl Fn(&str) -> bool) -> Options<'a> {
    let mut o = Options { short: Vec::new(), long: Vec::new(), rest: None, longest: 0 };
    let mut i = 1;
    while let Some(a) = args.get(i) {
        i += 1;
        if a == "--" {
            o.rest = Some(i);
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            o.longest = o.longest.max(a.len());
            let (name, joined) = long.split_once('=').map_or((long, false), |(n, _)| (n, true));
            o.long.push(name);
            if !joined && long_takes.iter().any(|l| l.starts_with(name)) {
                i += 1;
            }
        } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            o.longest = o.longest.max(a.len());
            for (at, c) in cluster.char_indices() {
                o.short.push(c);
                if takes.contains(c) {
                    i += usize::from(at + c.len_utf8() == cluster.len());
                    break;
                }
                if optional.contains(c) {
                    break;
                }
            }
        } else if !skip(a) {
            o.rest = Some(i - 1);
            break;
        }
    }
    o
}

fn refuse(reason: &'static str) -> Decision {
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    }
}

/// sudo's short options that take a value, from `man sudo` on macOS 26 and
/// sudo's own option string, which adds `-a`, `-c`, `-r` and `-t`; `-h`
/// takes one only joined on, as `-hhost`.
const SUDO_TAKES: &str = "aCcDgpRrTtUu";
/// sudo's long options that take a value.
const SUDO_LONG_TAKES: [&str; 13] = [
    "auth-type",
    "chdir",
    "chroot",
    "close-from",
    "command-timeout",
    "group",
    "host",
    "login-class",
    "other-user",
    "prompt",
    "role",
    "type",
    "user",
];

/// The decision for a session's run of sudo, with its arguments, argv[0]
/// first: refused when its options tell it to read the password from
/// standard input (`-S`, `--stdin`) or from an askpass program (`-A`,
/// `--askpass`), the long ones by any beginning, as getopt takes them, and
/// a short one in any cluster. sudo reads on past a `VAR=value` among its
/// options, so that is read past too; its command's own options are not
/// sudo's. One whose arguments were not read whole is refused only when its
/// options may run into what was left out. Ordinary sudo, which asks at the
/// terminal, is not this rule's.
pub fn decide_sudo(args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        None => NOT_OURS,
        Some(_) => judge_sudo(args, whole),
    }
}

/// sudo's arguments judged as [`decide_sudo`] judges a session's, whoever
/// runs it; the late path, which knows no session, asks this.
pub(crate) fn judge_sudo(args: &[String], whole: bool) -> Decision {
    let o = options(args, SUDO_TAKES, "h", &SUDO_LONG_TAKES, |a| a.contains('='));
    let elsewhere = o.short.iter().any(|c| matches!(c, 'S' | 'A'))
        || o.long.iter().any(|n| !n.is_empty() && ("stdin".starts_with(n) || "askpass".starts_with(n)));
    if elsewhere {
        refuse("sudo told to take the password other than at the terminal, from an agent session")
    } else if !whole && (o.rest.is_none() || o.longest > LONGEST_OPTION) {
        refuse("sudo with options too long to read whole, from an agent session")
    } else {
        NOT_OURS
    }
}

/// security's commands judged here, each with the shortest beginning of
/// its name that security runs it by. security runs the first command in
/// its list that begins with the word it is given, shown on macOS 26:
/// `security list-k` lists the keychains, and `security u -h`, `du -h`,
/// `e -h` and `d -h` print the usage of unlock-keychain, dump-keychain,
/// export and default-keychain. set-keychain-settings comes before
/// set-keychain-password in that list, and authorize before
/// authorizationdb, so `security set-keychain-p -h` and `au -h` print the
/// usage of set-keychain-password and authorize, and `set-keychain- -h`
/// that of set-keychain-settings (macOS 26.5).
pub(crate) const UNLOCK: (&str, usize) = ("unlock-keychain", 1);
pub(crate) const DUMP: (&str, usize) = ("dump-keychain", 2);
pub(crate) const EXPORT: (&str, usize) = ("export", 1);
pub(crate) const SET_PASSWORD: (&str, usize) = ("set-keychain-password", 14);
pub(crate) const AUTHORIZE: (&str, usize) = ("authorize", 2);
/// `execute-with-privileges` is the only command that begins `exe`.
const EXECUTE_WITH_PRIVILEGES: (&str, usize) = ("execute-with-privileges", 3);

/// security's commands that print one saved password with `-w` or `-g`
/// ([`decide_saved_password`]). `find-generic-password` is the first command
/// that begins with `f`, and `find-internet-password` comes before
/// `find-identity`.
pub(crate) const FIND_GENERIC: (&str, usize) = ("find-generic-password", 1);
pub(crate) const FIND_INTERNET: (&str, usize) = ("find-internet-password", 6);
/// The options of each that take a value, from `man security` on macOS 26.
const FIND_GENERIC_TAKES: &str = "acCDGjls";
const FIND_INTERNET_TAKES: &str = "acCdDjlpPrst";

/// The Keychain's items handed over by security (R-020), as a protected
/// thing: exported, dumped decrypted, dumped with their access lists open to
/// editing, or one password printed.
pub const KEYCHAIN_ITEMS: Protected = Protected {
    rule: crate::LOGIN_KEYCHAIN.rule,
    what: "Keychain items",
    credential: Credential::Keychain,
    tier: Tier::Zero,
};

/// Whether `word`, given to security as its command, runs `command`: a
/// beginning of its name at least as long as its shortest. security reads a
/// command in lower case only, so a word in another case fails there; it is
/// taken as the command all the same, which refuses a run that fails and
/// lets none through that runs.
pub(crate) fn runs_command(word: &str, (command, shortest): (&str, usize)) -> bool {
    (shortest..=command.len()).contains(&word.len()) && command[..word.len()].eq_ignore_ascii_case(word)
}

/// The command a run of security was given, and the arguments after it,
/// the options before it read as security reads them: None when none was
/// read.
pub(crate) fn security_command(args: &[String]) -> Option<(&str, &[String])> {
    let o = options(args, "p", "", &[], |_| false);
    let at = o.rest.filter(|i| *i < args.len())?;
    Some((args[at].as_str(), &args[at + 1..]))
}

/// A decision of R-020, the Keychain's files, whose items these runs of
/// security would hand over.
fn keychain(reason: &'static str) -> Decision {
    Decision {
        would: Verdict::Deny,
        rule: Some(crate::LOGIN_KEYCHAIN.rule),
        reason,
    }
}

/// The decision for a session's run of security, with its arguments,
/// argv[0] first. Refused under this rule when it unlocks a keychain, in any
/// form, since `-p` takes the password and without it security prompts for
/// one; when it sets a keychain's password, which checks the old one, given
/// with `-o` or prompted for; when it asks for an authorization, whose `-c`
/// and `-C` prompt for a password and check it, in any form; and when it
/// reads its commands from standard input, where Guard cannot see them
/// (`-i`, or `-p` before the command, which implies it; `man security` on
/// macOS 26). Refused under R-020 when it exports items, in any form, or
/// dumps a keychain decrypted, or in its interactive mode for editing the
/// items' access lists (dump-keychain's `-d` and `-i`, alone or in a
/// cluster, wherever they stand among the command's arguments): a plain
/// dump-keychain, which lists items without their secrets, and the
/// `find-*-password` commands with `-w` or `-g`, by which tools such as gh
/// and Claude Code read their own logins, are not refused here
/// ([`decide_saved_password`] judges them by who asks). One whose
/// arguments were not read whole is refused unless its command was read,
/// with options short enough not to have been cut, and is not dump-keychain,
/// whose `-d` or `-i` could be among those left out. Its `execute-with-privileges`
/// command, which draws a prompt for an administrator's password, is refused
/// from a session whoever it is; `judge_security`, which the late path asks
/// for every process, does not know it.
pub fn decide_security(args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        None => NOT_OURS,
        Some(_) => {
            let judged = judge_security(args, whole);
            if judged.rule.is_none() && security_command(args).is_some_and(|(c, _)| runs_command(c, EXECUTE_WITH_PRIVILEGES)) {
                refuse("security asked to run a program with administrator privileges, from an agent session")
            } else {
                judged
            }
        }
    }
}

/// security's arguments judged as [`decide_security`] judges a session's,
/// whoever runs it; the late path, which knows no session, asks this.
pub(crate) fn judge_security(args: &[String], whole: bool) -> Decision {
    let o = options(args, "p", "", &[], |_| false);
    let at = o.rest.filter(|i| *i < args.len());
    let command = at.map(|i| args[i].as_str());
    let after = at.map_or(&[][..], |i| &args[i + 1..]);
    let dumps = command.is_some_and(|c| runs_command(c, DUMP));
    let dump_flag = |flag: char| {
        dumps && after.iter().take_while(|a| *a != "--").any(|a| a.strip_prefix('-').is_some_and(|flags| flags.contains(flag)))
    };
    let runs = |c: (&str, usize)| command.is_some_and(|word| runs_command(word, c));
    if o.short.iter().any(|c| matches!(c, 'i' | 'p')) {
        refuse("security reading its commands from standard input, from an agent session")
    } else if runs(UNLOCK) {
        refuse("a keychain unlocked with security from an agent session")
    } else if runs(SET_PASSWORD) {
        refuse("a keychain's password, which checks the old one, set with security from an agent session")
    } else if runs(AUTHORIZE) {
        refuse("an authorization, which can check a password, asked for with security from an agent session")
    } else if runs(EXPORT) {
        keychain("the Keychain's items exported with security from an agent session")
    } else if dump_flag('d') {
        keychain("the Keychain's items dumped decrypted with security from an agent session")
    } else if dump_flag('i') {
        keychain("the Keychain's items dumped with their access lists open to editing, with security, from an agent session")
    } else if !whole && dumps {
        keychain("security's dump-keychain with arguments too long to read whole, from an agent session")
    } else if !whole && (command.is_none() || o.longest > LONGEST_OPTION) {
        refuse("security with arguments too long to read whole, from an agent session")
    } else {
        NOT_OURS
    }
}

/// What a record keeps, in place of the arguments, of a run of security that
/// would print one saved password, and its block's detail: which the command
/// was, and never whose password.
pub const ONE_PASSWORD: &str = "one password";

/// The same for the last ask a session is told of, whose telling says that
/// no more are told.
pub const LAST_PASSWORD: &str = "one password, the last ask of its session told";

/// The same for one a shell asked for under the name of the login the
/// session's own agent keeps ([`AGENTS_LOGIN`]).
pub const LOGIN_PASSWORD: &str = "one password, named as the agent's login";

/// A run of security that would print one saved password.
struct Asked<'a> {
    /// The service of the generic password it names, where its arguments are of
    /// the plainest form, so that nothing in them could name another item.
    service: Option<&'a str>,
}

/// What a run of security asks, where it would print one saved password:
/// `-w` or `-g` among the command's options, or arguments cut before those
/// ended, which could hold either. An option's value is no option. security
/// reads no option past a keychain's name; one of the two is looked for there
/// all the same, so that no order hides it, and nothing else is.
///
/// A service is given only for `find-generic-password`, spelt whole and the
/// first argument, with each option one that is known, given once and before
/// any keychain's name, and no value that looks like an option.
fn asked_password(args: &[String], whole: bool) -> Option<Asked<'_>> {
    let (command, after) = security_command(args)?;
    let internet = !runs_command(command, FIND_GENERIC);
    if internet && !runs_command(command, FIND_INTERNET) {
        return None;
    }
    let takes = if internet { FIND_INTERNET_TAKES } else { FIND_GENERIC_TAKES };
    let mut plain = args.get(1).is_some_and(|c| c == FIND_GENERIC.0);
    let (mut prints, mut ended, mut operand) = (false, false, false);
    let (mut service, mut given) = (None, Vec::new());
    let mut words = after.iter();
    while let Some(word) = words.next() {
        if word == "--" && !operand {
            (ended, plain) = (true, false);
            break;
        }
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) else {
            operand = true;
            continue;
        };
        plain &= !operand;
        for (at, c) in cluster.char_indices() {
            prints |= matches!(c, 'w' | 'g');
            plain &= !given.contains(&c) && (matches!(c, 'w' | 'g') || takes.contains(c));
            if plain {
                given.push(c);
            }
            if takes.contains(c) {
                let joined = &cluster[at + c.len_utf8()..];
                if !operand {
                    let value = if joined.is_empty() { words.next().map(String::as_str) } else { Some(joined) };
                    plain &= value.is_some_and(|v| !v.starts_with('-'));
                    if c == 's' {
                        service = value;
                    }
                }
                break;
            }
        }
    }
    let cut = !whole && !ended;
    (prints || cut).then_some(Asked { service: service.filter(|_| plain && !cut) })
}

/// A number for what a run of security asks for, every argument but the
/// program's own name counted, by `keys`, which the caller makes at random and
/// never writes down: it names no item.
pub fn saved_item(args: &[String], whole: bool, keys: &impl std::hash::BuildHasher) -> u64 {
    keys.hash_one((args.get(1..), whole))
}

/// The beginning of the service gh keeps its logins under, `gh:github.com`.
const GH_SERVICE: &str = "gh:";

/// How the service begins that an agent keeps its own login under, for one
/// that asks for it through a shell. Claude Code 2.1 runs `security` itself and
/// also as a line it gives to `/bin/sh`.
fn login_service(kind: model::AgentKind) -> Option<&'static str> {
    (kind == model::AgentKind::ClaudeCode).then_some("Claude Code")
}

/// A shell of a session asked for the login the session's own agent keeps:
/// let through and recorded, and the developer not told, though any other
/// program of the session could have had the shell ask.
pub const AGENTS_LOGIN: Decision = Decision {
    would: Verdict::Log,
    rule: Some(crate::LOGIN_KEYCHAIN.rule),
    reason: "the agent's own login asked of the Keychain with security by a shell, let through and recorded",
};

/// The decision for a session's run of security that would print one saved
/// password (R-020), with its arguments, argv[0] first, run by the program at
/// `by`, whose code is `code`. Refused to an install or build script, and to
/// code from outside, by the property that keeps saved tokens from them
/// (R-022), whatever program of theirs asks: a script can run the real gh, and
/// have it print its login, as well as take its name. Told elsewhere, but for a
/// coding agent's own program, which reads its login so, for macOS's own shell
/// asking for that login ([`AGENTS_LOGIN`]), and for gh asking for its own in a
/// session an exception could cover. gh is known by its file's name and what it
/// asks for, since most builds of it carry no team's signature: a program that
/// takes the name is given only what `gh auth token` prints to anyone who can
/// run gh.
pub fn decide_saved_password(args: &[String], whole: bool, agent: Option<&AgentTag>, by: &str, code: &Code<'_>) -> Decision {
    let Some(tag) = agent else { return NOT_OURS };
    let Some(asked) = asked_password(args, whole) else { return NOT_OURS };
    if tag.profile().secret_reads_refused {
        return keychain("a saved password asked of the Keychain with security, from a session of a package's code or of code from outside");
    }
    let program = by.rsplit('/').next().unwrap_or(by);
    let named = |own: &str| asked.service.is_some_and(|s| s.starts_with(own));
    if crate::agents_own_program(code) || (program == "gh" && tag.kind.profile().exception && named(GH_SERVICE)) {
        return NOT_OURS;
    }
    if code.platform && crate::commands::is_shell(program) && login_service(tag.kind).is_some_and(named) {
        return AGENTS_LOGIN;
    }
    Decision {
        would: Verdict::Log,
        rule: Some(crate::LOGIN_KEYCHAIN.rule),
        reason: "a saved password asked of the Keychain with security, let through and told",
    }
}

/// What each argument of an osascript run is, as it reads its options.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    /// The program's name, an option or the language or flags it takes.
    Option,
    /// Script text: the value of a `-e`, which is the rest of its own
    /// argument, from this byte, or else the whole of the next one.
    Statement(std::ops::Range<usize>),
    /// A script file, or what the script is given as its own arguments.
    Other,
}

/// The parts of osascript's arguments, argv[0] first, as it reads its
/// options: each `-e`'s value, `-l` and `-s` passed over with theirs, up to
/// the first word that is no option, which is a script file, and what follows
/// it. A file or standard input is not seen.
fn parts(args: &[String]) -> Vec<Part> {
    let mut found = vec![Part::Other; args.len()];
    let mut at = 0;
    if !args.is_empty() {
        found[0] = Part::Option;
        at = 1;
    }
    while at < args.len() {
        let Some(options) = args[at].strip_prefix('-').filter(|o| !o.is_empty() && !o.starts_with('-')) else {
            break;
        };
        found[at] = Part::Option;
        let flag = options.char_indices().find(|(_, c)| matches!(c, 'e' | 'l' | 's'));
        at += 1;
        if let Some((pos, c)) = flag {
            let attached = 1 + pos + c.len_utf8();
            let (index, from) = if attached < args[at - 1].len() { (at - 1, attached) } else { (at, 0) };
            if index < args.len() {
                found[index] = if c == 'e' { Part::Statement(from..args[index].len()) } else { Part::Option };
                at = index + 1;
            }
        }
    }
    found
}

/// The statements osascript is given: the values of its `-e` options.
fn statements(args: &[String]) -> Vec<&str> {
    parts(args)
        .into_iter()
        .enumerate()
        .filter_map(|(i, part)| match part {
            Part::Statement(r) => Some(&args[i][r]),
            _ => None,
        })
        .collect()
}

/// Whether osascript's arguments, argv[0] first, hold script text for a
/// window that hides what a person types or asks for administrator
/// privileges (`script::asks`): the words of the parameter, or of its code,
/// anywhere in the statements and the script's own arguments alike, which a
/// script can run as text, in code, in a string, in a comment,
/// however they are cased, split, spaced or escaped, so that no reading of the
/// language can hide them. Text that only mentions them is refused with the
/// rest, a file's name among it. The one exemption is a script that is wholly
/// a `display notification` statement, whose arguments are still read. A
/// script read from a file or from standard input is not in the arguments and
/// is not seen, nor is one taken from the environment or the clipboard, or
/// built from pieces.
pub fn asks_in_a_window(args: &[String]) -> bool {
    reading(args) != crate::script::Reading::Clear
}

/// What a record puts after the statement count of an osascript run whose
/// text holds an escape that cannot be read and does not name the words. A
/// script's own text cannot make it: the form puts `_` for a word of its own.
pub const UNREADABLE: &str = "[escape unreadable]";

/// [`asks_in_a_window`], saying whether it was the words or only an escape
/// that cannot be read.
pub fn reading(args: &[String]) -> crate::script::Reading {
    let parts = parts(args);
    let exempt = crate::script::notification_only(&statements(args));
    let texts: Vec<&str> = args
        .iter()
        .zip(&parts)
        .filter_map(|(a, part)| match part {
            Part::Option => None,
            Part::Statement(_) if exempt => None,
            Part::Statement(r) => Some(&a[r.clone()]),
            Part::Other => Some(a.as_str()),
        })
        .collect();
    crate::script::reading(&texts)
}

/// Whether `a` is a set of osascript's own options, `-e`, `-ss`, `-l`: a dash
/// and up to four of the letters it takes.
fn is_option(a: &str) -> bool {
    a.strip_prefix('-').is_some_and(|o| (1..=4).contains(&o.len()) && o.bytes().all(|c| b"eilosh".contains(&c)))
}

/// The arguments of a run of osascript as a record keeps them: its name, how
/// many statements it was given and at most how many bytes, which is the next
/// power of two at or above their number, never the number, then each argument
/// in the form that keeps only the words of the languages
/// (`script::vocabulary_form`). The options before the script are kept as they
/// are, and only those: an argument shaped like an option after the script is
/// text. Of what a script holds that is not one of those words nothing is in
/// it, no digit and no length, and no more than a few marks together.
pub fn vocabulary_args(args: &[String]) -> Vec<String> {
    let parts = parts(args);
    let statements = parts.iter().filter(|p| matches!(p, Part::Statement(_))).count();
    let bytes: usize = args.iter().skip(1).map(String::len).sum();
    let bucket = if bytes == 0 { 0 } else { bytes.next_power_of_two() };
    let mut out = vec!["osascript".to_owned(), format!("[{statements} statements, at most {bucket} bytes]")];
    // Only a `\u{` can be an escape that cannot be read, so a text with none is not read again.
    if args.iter().any(|a| a.contains("\\u{")) && reading(args) == crate::script::Reading::Doubt {
        out.push(UNREADABLE.to_owned());
    }
    let form = |a: &str| if is_option(a) { a.to_owned() } else { crate::script::vocabulary_form(a) };
    for (a, part) in args.iter().zip(&parts).skip(1) {
        match part {
            Part::Statement(r) => {
                if r.start > 0 {
                    out.push(form(&a[..r.start]));
                }
                out.push(crate::script::vocabulary_form(&a[r.clone()]));
            }
            Part::Option => out.push(form(a)),
            Part::Other => out.push(crate::script::vocabulary_form(a)),
        }
    }
    out
}

/// The decision for a session's run of osascript under this rule: refused
/// from an install or build script's session whatever it runs; from any
/// other session's when its script text, in the arguments, draws a window
/// that hides what is typed or asks for administrator privileges. Every
/// other osascript from such a session is R-018's to tell, as one whose
/// script is in a file or on standard input is, or whose arguments were cut.
pub fn decide_osascript(args: &[String], agent: Option<&AgentTag>) -> Decision {
    decide_osascript_read(args, true, agent)
}

/// [`decide_osascript`] for arguments read whole or not: a session's run whose
/// arguments were cut, past the bound of what an exec can hold or of how many
/// the daemon takes, is refused too, since what was left out could be the
/// window, and no real script runs so long.
pub fn decide_osascript_read(args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(t) if t.profile().osascript_refused => Decision {
            would: Verdict::Deny,
            rule: Some(RULE),
            reason: "AppleScript run from a script's session",
        },
        Some(_) if asks_in_a_window(args) => Decision {
            would: Verdict::Deny,
            rule: Some(RULE),
            reason: "AppleScript text naming a hidden answer or administrator privileges, from a session",
        },
        Some(_) if !whole => Decision {
            would: Verdict::Deny,
            rule: Some(RULE),
            reason: "AppleScript with arguments too long to read whole, from a session",
        },
        _ => NOT_OURS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag {
            kind,
            session: "800.2".into(),
            root_token: ProcessToken::for_test(800, 2),
            outer: None,
        }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    /// security's `execute-with-privileges`, which draws a prompt for an
    /// administrator's password, is refused from every session by every
    /// beginning that runs it, and by no process outside one; the late path's
    /// judgement of security, which knows no session, does not know it, and
    /// no other decision for security changes.
    #[test]
    fn a_session_may_not_have_security_ask_for_administrator_privileges() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
            for a in [
                &["security", "execute-with-privileges", "/bin/ls"][..],
                &["security", "exe", "/bin/ls"],
                &["security", "execute", "/bin/ls"],
                &["security", "EXECUTE-WITH-PRIVILEGES", "/bin/ls"],
                &["security", "-q", "execute-with-privileges", "/bin/ls"],
                &["/tmp/s", "exe"],
            ] {
                let d = decide_security(&args(a), true, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
                assert_eq!(decide_security(&args(a), true, None), NOT_OURS, "{a:?}: the developer's own");
                assert_eq!(judge_security(&args(a), true), NOT_OURS, "{a:?}: the late path does not know it");
            }
        }
        for a in [&["security", "ex", "-k", "x"][..], &["security", "e"], &["security", "export"], &["security", "error", "-1"], &["security", "help", "execute-with-privileges"], &["security", "exec-"], &["security", "execute-with-privilegesx", "x"]] {
            let d = decide_security(&args(a), true, Some(&tag(AgentKind::ClaudeCode)));
            assert_eq!(d, judge_security(&args(a), true), "{a:?}: another command's own decision stands");
        }
    }

    /// dscl is known by its path or its Apple signature; an ad hoc copy
    /// claiming the identifier is not.
    #[test]
    fn dscl_is_known_by_signature_or_path() {
        assert!(dscl("/usr/bin/dscl", Some("com.apple.dscl"), true));
        assert!(dscl("/System/Volumes/Data/usr/bin/DSCL", None, false));
        assert!(dscl("/tmp/d", Some("com.apple.dscl"), true), "a copy");
        assert!(!dscl("/tmp/d", Some("com.apple.dscl"), false), "an ad hoc claim");
        assert!(!dscl("/usr/bin/dscacheutil", Some("com.apple.dscacheutil"), true));
    }

    /// Checking the login password is refused from every session, its
    /// arguments not read whole too; dscl's other work, and the developer's
    /// own check, are untouched.
    #[test]
    fn a_session_may_not_check_the_login_password() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
            for a in [
                &["dscl", ".", "-authonly", "e2", "x"][..],
                &["dscl", "/Local/Default", "authonly", "e2"],
                &["/tmp/d", ".", "-AuthOnly", "e2", "x"],
                &["dscl", "-plist", ".", "-AUTHONLY", "e2"],
            ] {
                let d = decide_dscl(&args(a), true, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
            }
            let read = args(&["dscl", ".", "-read", "/Users/e2", "UserShell"]);
            assert_eq!(decide_dscl(&read, true, Some(&tag(kind))), NOT_OURS, "{kind:?}");
            let d = decide_dscl(&read, false, Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}: not read whole");
        }
        // The program's own name is not a command.
        assert_eq!(decide_dscl(&args(&["authonly", ".", "-list", "/Users"]), true, Some(&tag(AgentKind::Codex))), NOT_OURS);
        for whole in [true, false] {
            assert_eq!(decide_dscl(&args(&["dscl", ".", "-authonly", "e2", "x"]), whole, None), NOT_OURS, "the developer's own");
        }
    }

    /// `dscl`'s other ways to check a password are refused from every
    /// session: a password given with `-P`, `auth` and its other name `su`
    /// in any form, and a dscl given no command, which reads its commands
    /// from standard input. Commands that only read are untouched, and so is
    /// the developer.
    #[test]
    fn a_session_may_not_check_a_password_any_other_way() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
            for a in [
                &["dscl", "-u", "e2", "-P", "x", ".", "-read", "/Users/e2"][..],
                &["dscl", "-P", "x", ".", "-list", "/Users"],
                &["dscl", ".", "-read", "/Users/e2", "-P", "x"],
                &["dscl", "-u", "e2", "-Px", ".", "-read", "/Users/e2"],
                &["dscl", ".", "-auth", "e2", "x"],
                &["dscl", ".", "auth", "e2", "x"],
                &["dscl", ".", "-AUTH", "e2"],
                &["dscl", "/Local/Default", "--Auth", "e2"],
                &["dscl", ".", "su", "e2", "x"],
                &["dscl", ".", "-Su", "e2"],
                &["dscl", ".", "AuthOnly", "e2", "x"],
                &["dscl", "-plist", ".", "--authonly", "e2"],
                // No command, so commands are read from standard input.
                &["dscl", "."],
                &["dscl", "/Local/Default"],
                &["dscl", "localhost"],
                &["dscl"],
                &[],
                &["dscl", "-q"],
                &["dscl", "-u", "e2", "-p", "."],
                &["dscl", "-plist", "-raw", "-url", "."],
                &["dscl", "-x", "."],
                &["dscl", ".", "-q"],
                &["dscl", ".", "-Raw", "-U", "e2"],
                &["dscl", "-f", "/tmp/db", "localonly"],
                // -p, which prompts for -u's password, and
                // passwd, which checks the old password, in any form.
                &["dscl", "-u", "e2", "-p", ".", "-read", "/Users/e2"],
                &["dscl", "-p", ".", "-list", "/Users"],
                &["dscl", ".", "-passwd", "/Users/e2", "old", "new"],
                &["dscl", ".", "passwd", "/Users/e2", "new"],
                &["dscl", "/Local/Default", "--PassWD", "/Users/e2"],
            ] {
                let d = decide_dscl(&args(a), true, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
            }
            for a in [
                &["dscl", ".", "-read", "/Users/e2"][..],
                &["dscl", ".", "read", "/Users/e2", "UserShell"],
                &["dscl", "-plist", ".", "-read", "/Users/e2"],
                &["dscl", ".", "-list", "/Users", "UniqueID"],
                &["dscl", "-q", "/Local/Default", "-search", "/Users", "RealName", "x"],
                &["dscl", ".", "-read", "/Users/su"],
                &["dscl", ".", "-read", "/Users/e2", "AuthenticationAuthority"],
                &["dscl", ".", "-read", "/Users/passwd"],
                &["dscl", "-url", ".", "-read", "/Users/e2"],
                &["dscl", "-f", "/tmp/db", "localonly", "-list", "/Local/Target/Users"],
                &["dscl", ".", "."],
            ] {
                assert_eq!(decide_dscl(&args(a), true, Some(&tag(kind))), NOT_OURS, "{kind:?} {a:?}");
            }
        }
        for a in [&["dscl", "-u", "e2", "-P", "x", "."][..], &["dscl", "."], &["dscl", ".", "su", "e2"]] {
            for whole in [true, false] {
                assert_eq!(decide_dscl(&args(a), whole, None), NOT_OURS, "the developer's own: {a:?}");
            }
        }
    }

    const SESSIONS: [AgentKind; 5] =
        [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest];

    /// sudo and security are known by their paths or their Apple
    /// signatures; an ad hoc copy claiming the identifier is not.
    #[test]
    fn sudo_and_security_are_known_by_signature_or_path() {
        assert!(sudo("/usr/bin/sudo", Some("com.apple.sudo"), true));
        assert!(sudo("/usr/bin/sudo", None, false));
        assert!(sudo("/tmp/s", Some("com.apple.sudo"), true), "a copy");
        assert!(!sudo("/tmp/s", Some("com.apple.sudo"), false), "an ad hoc claim");
        assert!(security("/usr/bin/security", Some("com.apple.security"), true));
        assert!(security("/System/Volumes/Data/usr/bin/security", None, false));
        assert!(security("/tmp/k", Some("com.apple.security"), true), "a copy");
        assert!(!security("/tmp/k", Some("com.apple.security"), false), "an ad hoc claim");
        assert!(!sudo("/usr/bin/su", Some("com.apple.su"), true) && !security("/usr/bin/su", Some("com.apple.su"), true));
    }

    /// Sudo told to take the password from standard input or
    /// an askpass program is refused from every session, however its options
    /// are spelt; its command's own options, an option's value, and ordinary
    /// sudo are not this rule's, and the developer's is untouched.
    #[test]
    fn a_session_may_not_give_sudo_the_password_other_than_at_the_terminal() {
        for kind in SESSIONS {
            for a in [
                &["sudo", "-S", "-v"][..],
                &["sudo", "-S", "-v", "-p", ""],
                &["sudo", "--stdin", "true"],
                &["sudo", "--std", "true"],
                &["sudo", "-A", "ls"],
                &["sudo", "--askpass", "ls"],
                &["sudo", "--ask", "ls"],
                &["sudo", "-kS", "true"],
                &["sudo", "-vS"],
                &["sudo", "-nA", "-v"],
                &["sudo", "-u", "root", "-S", "true"],
                &["sudo", "--user", "root", "-S", "true"],
                &["sudo", "--user=root", "-A", "true"],
                &["sudo", "-hhost", "-S", "true"],
                &["sudo", "FOO=bar", "-S", "true"],
                &["/tmp/s", "-S", "-v"],
            ] {
                let d = decide_sudo(&args(a), true, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
            }
            for a in [
                &["sudo", "-v"][..],
                &["sudo", "-n", "true"],
                &["sudo", "-k"],
                &["sudo", "-l"],
                &["sudo", "ls", "-S"],
                &["sudo", "grep", "-A", "3", "x", "f"],
                &["sudo", "-u", "S", "true"],
                &["sudo", "-uS", "true"],
                &["sudo", "-p", "-S", "true"],
                &["sudo", "--prompt", "-A", "true"],
                &["sudo", "-D", "/tmp", "sort", "-S", "1M", "f"],
                &["sudo", "--", "-S"],
                &["sudo", "/bin/launchctl", "kill", "CONT", "system/x"],
                &["sudo"],
            ] {
                assert_eq!(decide_sudo(&args(a), true, Some(&tag(kind))), NOT_OURS, "{kind:?} {a:?}");
            }
            // Not read whole: refused only when its options may run into
            // what was left out.
            let s = Some(tag(kind));
            assert_eq!(decide_sudo(&args(&["sudo", "rm", "f1", "f2"]), false, s.as_ref()), NOT_OURS, "{kind:?}");
            let long = format!("-{}", "v".repeat(LONGEST_OPTION));
            for a in [&["sudo", "-v"][..], &["sudo", "-u", "root"], &["sudo", &long, "true"]] {
                let d = decide_sudo(&args(a), false, s.as_ref());
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}: not read whole");
            }
        }
        for whole in [true, false] {
            assert_eq!(decide_sudo(&args(&["sudo", "-S", "-v"]), whole, None), NOT_OURS, "the developer's own");
        }
    }

    /// Security's unlocking of a keychain, by its command's
    /// name or any beginning of it, with or without a password, and security
    /// reading its commands from standard input, are refused from every
    /// session; its other commands are not this rule's, and the developer's
    /// own unlocking is untouched.
    #[test]
    fn a_session_may_not_unlock_a_keychain_with_security() {
        for kind in SESSIONS {
            for a in [
                &["security", "unlock-keychain", "-p", "x"][..],
                &["security", "unlock-keychain"],
                &["security", "unlock-keychain", "/Users/e2/Library/Keychains/login.keychain-db"],
                &["security", "unlock-keychain", "-u"],
                &["security", "-q", "unlock-keychain", "-p", "x"],
                &["security", "-v", "--", "unlock-keychain"],
                &["security", "unlock"],
                &["security", "unl", "-p", "x"],
                &["security", "u"],
                &["security", "UNLOCK-Keychain"],
                &["security", "-i"],
                &["security", "-qi"],
                &["security", "-p", "k>"],
                &["security", "-pk>"],
                &["/tmp/k", "unlock-keychain", "-p", "x"],
            ] {
                let d = decide_security(&args(a), true, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
            }
            for a in [
                &["security", "find-generic-password", "-s", "x", "-w"][..],
                &["security", "list-keychains"],
                &["security", "list-k"],
                &["security", "lock-keychain", "-a"],
                &["security", "help", "unlock-keychain"],
                &["security", "-q", "find-certificate", "-p"],
                &["security", "unlock-keychains"],
                &["security"],
            ] {
                assert_eq!(decide_security(&args(a), true, Some(&tag(kind))), NOT_OURS, "{kind:?} {a:?}");
            }
            let s = Some(tag(kind));
            assert_eq!(decide_security(&args(&["security", "find-generic-password", "-s"]), false, s.as_ref()), NOT_OURS, "{kind:?}");
            for a in [&["security", "-q"][..], &["security", "-v", "--"]] {
                let d = decide_security(&args(a), false, s.as_ref());
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}: not read whole");
            }
        }
        for whole in [true, false] {
            assert_eq!(decide_security(&args(&["security", "unlock-keychain", "-p", "x"]), whole, None), NOT_OURS, "the developer's own");
        }
    }

    /// `security`'s export, in any form, and its dump of a keychain
    /// decrypted are refused from every session under R-020; a plain dump,
    /// which lists items without their secrets, and the find commands with
    /// `-w` or `-g`, by which gh and Claude Code read their own logins, are
    /// not. A dump whose arguments were not read whole is refused; the
    /// developer's own runs are untouched, and no argument is kept.
    #[test]
    fn a_session_may_not_export_or_decrypt_the_keychains_items_with_security() {
        let keychain = crate::LOGIN_KEYCHAIN.rule;
        for kind in SESSIONS {
            for a in [
                &["security", "dump-keychain", "-d"][..],
                &["security", "dump-keychain", "-d", "login.keychain"],
                &["security", "dump-keychain", "-ad"],
                &["security", "dump-keychain", "-r", "-da", "/Users/e2/Library/Keychains/login.keychain-db"],
                &["security", "dump-keychain", "login.keychain", "-d"],
                &["security", "-q", "dump-keychain", "-d"],
                &["security", "du", "-d"],
                &["security", "DUMP", "-d"],
                &["security", "export", "-k", "login.keychain"],
                &["security", "export"],
                &["security", "export", "-t", "privKeys", "-f", "pkcs12", "-o", "/tmp/k.p12"],
                &["security", "-v", "export", "-k", "login.keychain", "-p"],
                &["security", "e", "-k", "login.keychain"],
                &["security", "exp"],
                &["/tmp/k", "export", "-k", "login.keychain"],
            ] {
                let d = decide_security(&args(a), true, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(keychain)), "{kind:?} {a:?}");
            }
            for a in [
                &["security", "dump-keychain"][..],
                &["security", "dump-keychain", "/Users/e2/Library/Keychains/login.keychain-db"],
                &["security", "dump-keychain", "-a", "-r"],
                &["security", "dump-keychain", "--", "-d"],
                &["security", "find-generic-password", "-s", "x", "-w"],
                &["security", "find-generic-password", "-s", "gh:github.com", "-wa", "e2"],
                &["security", "find-internet-password", "-s", "example.com", "-g"],
                &["security", "default-keychain", "-d", "user"],
                &["security", "d", "-d", "user"],
                &["security", "export-smartcard"],
                &["security", "error", "-25300"],
            ] {
                assert_eq!(decide_security(&args(a), true, Some(&tag(kind))), NOT_OURS, "{kind:?} {a:?}");
            }
            let s = Some(tag(kind));
            let d = decide_security(&args(&["security", "dump-keychain", "-a"]), false, s.as_ref());
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(keychain)), "{kind:?}: a dump not read whole");
        }
        for whole in [true, false] {
            for a in [&["security", "dump-keychain", "-d"][..], &["security", "export", "-k", "login.keychain"]] {
                assert_eq!(decide_security(&args(a), whole, None), NOT_OURS, "the developer's own: {a:?}");
            }
        }
        assert_eq!(crate::LOGIN_KEYCHAIN.tier, Tier::Zero);
    }

    /// security's set-keychain-password, which checks the old password, and
    /// authorize, which can prompt for one and check it, are refused from
    /// every session under this rule, by their names or any beginning of
    /// them security runs them by; dump-keychain's `-i`, which opens the
    /// items' access lists to editing, is refused under R-020 as its `-d` is.
    /// The commands whose names they share a beginning with, and the
    /// developer's own runs, are untouched.
    #[test]
    fn a_session_may_not_set_a_keychain_password_authorize_or_edit_the_keychains_access_lists() {
        let keychain = crate::LOGIN_KEYCHAIN.rule;
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for a in [
                &["security", "set-keychain-password", "-o", "old", "-p", "new"][..],
                &["security", "set-keychain-password"],
                &["security", "set-keychain-password", "/Users/e2/Library/Keychains/login.keychain-db"],
                &["security", "set-keychain-p"],
                &["security", "set-keychain-pass", "-o", "old"],
                &["security", "SET-KEYCHAIN-PASSWORD"],
                &["security", "-q", "set-keychain-password"],
                &["security", "authorize", "-u", "system.preferences"],
                &["security", "authorize"],
                &["security", "au", "-C", "e2", "x"],
                &["security", "auth", "-c", "x"],
                &["security", "authoriz", "x"],
                &["security", "AUTHORIZE", "x"],
                &["/tmp/k", "authorize", "x"],
            ] {
                let d = decide_security(&args(a), true, s.as_ref());
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
            }
            for a in [
                &["security", "dump-keychain", "-i"][..],
                &["security", "dump-keychain", "-ai", "login.keychain"],
                &["security", "dump-keychain", "login.keychain", "-i"],
                &["security", "du", "-ri"],
            ] {
                let d = decide_security(&args(a), true, s.as_ref());
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(keychain)), "{kind:?} {a:?}");
            }
            for a in [
                &["security", "set-keychain-settings", "-l"][..],
                &["security", "set-keychain-", "-t", "300"],
                &["security", "set-keychain"],
                &["security", "a", "-a", "e2", "-s", "x"],
                &["security", "authorizationdb", "read", "system.login.console"],
                &["security", "authoriza", "read", "x"],
                &["security", "dump-keychain", "--", "-i"],
                &["security", "help", "authorize"],
            ] {
                assert_eq!(decide_security(&args(a), true, s.as_ref()), NOT_OURS, "{kind:?} {a:?}");
            }
        }
        for whole in [true, false] {
            for a in [
                &["security", "set-keychain-password"][..],
                &["security", "authorize", "-u", "x"],
                &["security", "dump-keychain", "-i"],
            ] {
                assert_eq!(decide_security(&args(a), whole, None), NOT_OURS, "the developer's own: {a:?}");
            }
        }
        assert_eq!((KEYCHAIN_ITEMS.rule, KEYCHAIN_ITEMS.tier), (keychain, Tier::Zero));
    }

    /// A script's AppleScript is refused; an agent's and the self-test's are
    /// not this rule's, and the developer's is untouched.
    #[test]
    fn a_script_may_not_run_applescript() {
        let harmless = args(&["osascript", "-e", "return 1"]);
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let d = decide_osascript(&harmless, Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
        }
        for kind in [AgentKind::ClaudeCode, AgentKind::GeminiCli, AgentKind::SelfTest] {
            assert_eq!(decide_osascript(&harmless, Some(&tag(kind))), NOT_OURS, "{kind:?}");
        }
        assert_eq!(decide_osascript(&harmless, None), NOT_OURS);
        assert_eq!((CHECK.tier, PROMPT.tier), (Tier::Zero, Tier::Zero));
    }

    /// Every kind of session, so every class.
    const EVERY_KIND: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    const ZSH: &str = "/bin/zsh";
    const GH: &str = "/opt/homebrew/Cellar/gh/2.90.0/bin/gh";
    const GHS: &[&str] = &["security", "find-generic-password", "-s", "gh:github.com", "-wa", "e2"];

    fn asked(a: &[&str], whole: bool, kind: AgentKind, by: &str, code: &Code<'_>) -> (Verdict, Option<&'static str>) {
        let d = decide_saved_password(&args(a), whole, Some(&tag(kind)), by, code);
        (d.would, d.rule)
    }

    const REFUSED: (Verdict, Option<&str>) = (Verdict::Deny, Some("R-020"));
    const TOLD: (Verdict, Option<&str>) = (Verdict::Log, Some("R-020"));
    const OPEN: (Verdict, Option<&str>) = (Verdict::Allow, None);

    /// One saved password printed is refused to a package's code and to code
    /// from outside, and told in every other session, in each form security
    /// takes; never judged for the developer, nor by what the late path asks.
    #[test]
    fn a_saved_password_is_refused_to_a_script_and_told_in_any_other_session() {
        for a in [
            &["security", "find-generic-password", "-s", "x", "-w"][..],
            &["security", "find-generic-password", "-g", "-s", "x"],
            &["security", "find-internet-password", "-s", "example.com", "-g"],
            &["security", "find-generic-password", "-wa", "e2", "-s", "x"],
            &["security", "find-generic-password", "-hw"],
            &["security", "find-internet-password", "-wga", "e2"],
            // `-d` is the domain's option to one, and none of the other's.
            &["security", "find-generic-password", "-dw"],
            &["security", "find-generic-password", "login.keychain", "-w"],
            &["security", "-q", "find-generic-password", "-w"],
            &["security", "-v", "--", "find-generic-password", "-w"],
            &["security", "f", "-w"],
            &["security", "find-", "-w"],
            &["security", "find-i", "-w"],
            &["security", "find-in", "-w"],
            &["security", "FIND-GENERIC-PASSWORD", "-w"],
            &["/tmp/k", "find-generic-password", "-w"],
        ] {
            for kind in EVERY_KIND {
                let expected = if kind.profile().secret_reads_refused { REFUSED } else { TOLD };
                assert_eq!(asked(a, true, kind, ZSH, &Code::UNKNOWN), expected, "{kind:?} {a:?}");
                assert_eq!(decide_security(&args(a), true, Some(&tag(kind))), NOT_OURS, "{kind:?} {a:?}: judged by who asks alone");
            }
            assert_eq!(judge_security(&args(a), true), NOT_OURS, "{a:?}: the late path does not know it");
            for whole in [true, false] {
                for by in [ZSH, GH] {
                    assert_eq!(decide_saved_password(&args(a), whole, None, by, &Code::UNKNOWN), NOT_OURS, "the developer's own: {a:?}");
                }
            }
        }
        let refused: Vec<AgentKind> = EVERY_KIND.into_iter().filter(|k| k.profile().secret_reads_refused).collect();
        assert_eq!(refused, [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::Content]);
        // A script inside an agent's session is held as a script.
        let outer = model::Outer { kind: AgentKind::ClaudeCode, session: "700.1".into(), outside: None };
        let nested = AgentTag { outer: Some(outer), ..tag(AgentKind::InstallScript) };
        assert_eq!(decide_saved_password(&args(&["security", "f", "-w"]), true, Some(&nested), ZSH, &Code::UNKNOWN).would, Verdict::Deny);
    }

    /// An item looked up without its password, certificates, identities, keys
    /// and lists stay open to every session, and so does an option's value
    /// that only looks like one of the two options.
    #[test]
    fn a_lookup_that_prints_no_password_is_not_judged() {
        for a in [
            &["security", "find-generic-password", "-s", "x"][..],
            &["security", "find-generic-password", "-a", "george", "-l", "wages"],
            &["security", "find-generic-password", "-swg", "-lwg"],
            &["security", "find-generic-password", "-s", "-w"],
            &["security", "find-internet-password", "-d", "-g", "-p", "-w", "-t", "-w"],
            &["security", "find-generic-password", "-s", "x", "--", "-w"],
            &["security", "find-generic-password", "w", "g"],
            &["security", "find-generic-password"],
            &["security", "find-certificate", "-p", "-w"],
            &["security", "find-identity", "-v", "-p", "codesigning"],
            &["security", "find-id", "-w"],
            &["security", "find-key", "-w"],
            &["security", "find-generic-passwords", "-w"],
            &["security", "find_generic_password", "-w"],
            &["security", "add-generic-password", "-a", "e2", "-w", "x"],
            &["security", "delete-generic-password", "-s", "x"],
            &["security", "list-keychains"],
            &["security", "dump-keychain"],
            &["security", "help", "find-generic-password", "-w"],
            &["security", "-w"],
            &["security"],
            &[],
        ] {
            for kind in EVERY_KIND {
                assert_eq!(asked(a, true, kind, ZSH, &Code::UNKNOWN), OPEN, "{kind:?} {a:?}");
            }
        }
    }

    /// Arguments cut before the options ended could hold either option, and a
    /// service among them another that comes later.
    #[test]
    fn a_saved_password_asked_with_its_arguments_cut_is_judged_as_asked() {
        for a in [&["security", "find-generic-password", "-s"][..], &["security", "find-internet-password"], &["security", "find-generic-password", "-s", "gh:github.com"], &["security", "find-generic-password", "login.keychain", "--"]] {
            assert_eq!(asked(a, false, AgentKind::InstallScript, GH, &Code::UNKNOWN), REFUSED, "{a:?}");
            assert_eq!(asked(a, false, AgentKind::ClaudeCode, GH, &Code::UNKNOWN), TOLD, "{a:?}");
        }
        assert_eq!(asked(&["security", "find-generic-password", "-s", "x", "--", "login.keychain"], false, AgentKind::InstallScript, ZSH, &Code::UNKNOWN), OPEN);
        assert_eq!(asked(&["security", "find-certificate"], false, AgentKind::InstallScript, ZSH, &Code::UNKNOWN), OPEN);
    }

    /// A coding agent's own program reads its login unremarked, by its
    /// signature or by being the session's own agent process, and neither
    /// stands for it in a script's session or with other code loaded into it.
    #[test]
    fn an_agents_own_program_reads_its_login_unremarked() {
        let ask = &["security", "find-generic-password", "-a", "e2", "-w", "-s", "Claude Code-credentials"];
        let claude = Code { signing_id: Some("com.anthropic.claude-code"), team_id: Some("Q6L2SF6YDW"), cs_flags: crate::CS_VALID, ..Code::UNKNOWN };
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        for code in [claude, own] {
            for kind in EVERY_KIND {
                let expected = if kind.profile().secret_reads_refused { REFUSED } else { OPEN };
                assert_eq!(asked(ask, true, kind, "/Users/e2/.local/share/claude/versions/2.1.319", &code), expected, "{kind:?}");
            }
            assert_eq!(asked(ask, true, AgentKind::ClaudeCode, "/x/claude", &Code { dyld_env: true, ..code }), TOLD);
        }
        for code in [Code { team_id: None, ..claude }, Code { cs_flags: 0, ..claude }, Code { signing_id: Some("codex"), ..claude }] {
            assert_eq!(asked(ask, true, AgentKind::ClaudeCode, "/x/claude", &code), TOLD, "{code:?}");
        }
    }

    /// macOS's own shell asking for the login the session's own agent keeps is
    /// recorded as that; by any other program, for any other item, or in any
    /// other kind of session, it is an ask like another.
    #[test]
    fn a_shell_asking_for_the_agents_own_login_is_known_as_that() {
        let ask = &["security", "find-generic-password", "-a", "e2", "-w", "-s", "Claude Code-credentials"][..];
        let apple = Code { platform: true, signing_id: Some("com.apple.sh"), ..Code::UNKNOWN };
        let by = |a: &[&str], whole, kind, by: &str, code: &Code<'_>| decide_saved_password(&args(a), whole, Some(&tag(kind)), by, code);
        for shell in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
            assert_eq!(by(ask, true, AgentKind::ClaudeCode, shell, &apple), AGENTS_LOGIN, "{shell}");
        }
        assert_eq!((AGENTS_LOGIN.would, AGENTS_LOGIN.rule), TOLD);
        for kind in EVERY_KIND.into_iter().filter(|k| *k != AgentKind::ClaudeCode) {
            let expected = if kind.profile().secret_reads_refused { REFUSED } else { TOLD };
            let d = by(ask, true, kind, "/bin/sh", &apple);
            assert_eq!(((d.would, d.rule), d == AGENTS_LOGIN), (expected, false), "{kind:?}");
        }
        for (a, whole, asker, code) in [
            (&["security", "find-generic-password", "-w", "-s", "example"][..], true, "/bin/sh", &apple),
            (&["security", "find-generic-password", "-w", "-s", "my Claude Code"], true, "/bin/sh", &apple),
            (&["security", "find-generic-password", "-w", "-a", "Claude Code"], true, "/bin/sh", &apple),
            (&["security", "find-generic-password", "-w", "-s", "Claude Code", "-s", "example"], true, "/bin/sh", &apple),
            (&["security", "find-internet-password", "-w", "-s", "Claude Code"], true, "/bin/sh", &apple),
            (ask, false, "/bin/sh", &apple),
            (ask, true, "/usr/bin/python3", &apple),
            (ask, true, "/tmp/sh", &Code::UNKNOWN),
        ] {
            let d = by(a, whole, AgentKind::ClaudeCode, asker, code);
            assert_eq!(((d.would, d.rule), d == AGENTS_LOGIN), (TOLD, false), "{asker} {a:?}");
        }
        // Inside code from outside, the agent's session is held as that.
        let within = AgentTag { outer: Some(model::Outer { kind: AgentKind::Content, session: "700.1".into(), outside: None }), ..tag(AgentKind::ClaudeCode) };
        assert_eq!(decide_saved_password(&args(ask), true, Some(&within), "/bin/sh", &apple).would, Verdict::Deny);
        assert_eq!(decide_saved_password(&args(ask), true, None, "/bin/sh", &apple), NOT_OURS, "the developer's own");
    }

    /// The number counts every argument, however the item is chosen, and says
    /// nothing without the keys.
    #[test]
    fn an_items_number_tells_items_apart_and_names_none() {
        use std::hash::RandomState;
        let keys = RandomState::new();
        let n = |a: &[&str], whole| saved_item(&args(a), whole, &keys);
        let one = &["security", "find-generic-password", "-s", "x", "-a", "e2", "-w"][..];
        assert_eq!(n(one, true), n(&["/tmp/k", "find-generic-password", "-s", "x", "-a", "e2", "-w"], true), "the program's own name");
        let mut all = vec![n(one, true), n(one, false), n(&[], true)];
        for f in FIND_GENERIC_TAKES.chars() {
            all.extend(["x", "y"].map(|v| n(&["security", "find-generic-password", &format!("-{f}"), v, "-w"], true)));
        }
        all.push(n(&["security", "find-internet-password", "-s", "x", "-w"], true));
        all.push(n(&["security", "find-generic-password", "-s", "x", "-w", "other.keychain"], true));
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!((all.len(), count), (count, 3 + 2 * FIND_GENERIC_TAKES.len() + 2));
        assert_ne!(n(one, true), saved_item(&args(one), true, &RandomState::new()));
    }

    /// The service an exception rests on is read only from arguments that could
    /// name no other item: in any other shape a script is refused, and an agent's
    /// session told, whatever program asks and whatever name stands in it.
    #[test]
    fn an_exception_needs_arguments_that_could_name_nothing_else() {
        let apple = Code { platform: true, signing_id: Some("com.apple.sh"), ..Code::UNKNOWN };
        let claude = AgentKind::ClaudeCode;
        let shape = |a: &[&str], own: &str| -> Vec<String> { ["security"].iter().chain(a).map(|w| w.replace("OWN", own)).collect() };
        let by = |a: &[&str], kind, whole| {
            let (shell, gh) = (shape(a, "Claude Code"), shape(a, "gh:x"));
            [decide_saved_password(&shell, whole, Some(&tag(kind)), "/bin/sh", &apple), decide_saved_password(&gh, whole, Some(&tag(kind)), "/tmp/gh", &Code::UNKNOWN)]
        };
        const F: &str = "find-generic-password";
        for a in [
            &[F, "-s", "OWN", "-w"][..],
            &[F, "-a", "e2", "-w", "-s", "OWN"],
            &[F, "-sOWN", "-wa", "e2"],
            &[F, "-gsOWN"],
            &[F, "-w", "-s", "OWN", "login.keychain", "other.keychain"],
        ] {
            assert_eq!(by(a, claude, true), [AGENTS_LOGIN, NOT_OURS], "{a:?}");
            assert!(by(a, AgentKind::InstallScript, true).iter().all(|d| d.would == Verdict::Deny), "{a:?}");
        }
        for a in [
            // Past a keychain's name security reads no option.
            &[F, "-w", "-s", "aws-prod", "login.keychain", "-s", "OWN"][..],
            &[F, "-w", "login.keychain", "-s", "OWN"],
            &[F, "-w", "login.keychain", "-sOWN"],
            &[F, "-w", "-s", "OWN", "login.keychain", "-s", "aws-prod"],
            &[F, "-w", "-s", "OWN", "login.keychain", "-a", "e2"],
            &[F, "-s", "OWN", "login.keychain", "-w"],
            &[F, "-w", "-s", "OWN", "login.keychain", "--"],
            &[F, "-w", "-l", "aws", "-", "-s", "OWN"],
            // An option given twice, in any form.
            &[F, "-w", "-s", "aws-prod", "-s", "OWN"],
            &[F, "-w", "-s", "OWN", "-s", "aws-prod"],
            &[F, "-w", "-saws-prod", "-sOWN"],
            &[F, "-w", "-a", "e2", "-a", "e3", "-s", "OWN"],
            &[F, "-ww", "-s", "OWN"],
            // The end of the options marked, and a value that looks like one.
            &[F, "-w", "-s", "OWN", "--"],
            &[F, "-w", "-s", "OWN", "--", "login.keychain"],
            &[F, "-w", "--", "-s", "OWN"],
            &[F, "-w", "-s", "--", "-s", "OWN"],
            &[F, "-w", "-l", "-s", "-s", "OWN"],
            &[F, "-w", "-l-", "-s", "OWN"],
            &[F, "-w", "-s", "OWN", "-a"],
            // Letters security does not know, long options, and a value that a
            // cluster joins to its option.
            &[F, "-w", "-x", "-s", "OWN"],
            &[F, "-h", "-w", "-s", "OWN"],
            &[F, "-w", "--service=OWN"],
            &[F, "-w", "--s", "OWN"],
            &[F, "-ws", "aws-prod", "OWN"],
            &[F, "-was", "OWN"],
            // The command shortened, after an option of security's, or the other.
            &["find-generic", "-w", "-s", "OWN"],
            &["-q", F, "-w", "-s", "OWN"],
            &["--", F, "-w", "-s", "OWN"],
            &["find-internet-password", "-w", "-s", "OWN"],
        ] {
            for d in by(a, claude, true) {
                assert_eq!(((d.would, d.rule), d == AGENTS_LOGIN), (TOLD, false), "{a:?}");
            }
            assert!(by(a, AgentKind::InstallScript, true).iter().all(|d| (d.would, d.rule) == REFUSED), "{a:?}");
        }
        assert!(by(&[F, "-w", "-s", "OWN"], claude, false).iter().all(|d| *d != AGENTS_LOGIN && d.would == Verdict::Log), "cut");
        // Nothing past the first keychain's name hides that a password is printed.
        for a in [&[F, "k", "-w"][..], &[F, "k", "-s", "-w"], &[F, "k", "--", "-g"], &[F, "k", "-xg"], &[F, "-", "-w"]] {
            assert!(by(a, claude, true).iter().all(|d| d.would == Verdict::Log), "{a:?}");
        }
        for a in [&[F, "k", "-s", "x"][..], &[F, "k", "-swg"], &[F, "k", "--", "x"]] {
            assert!(by(a, AgentKind::InstallScript, true).iter().all(|d| *d == NOT_OURS), "{a:?}");
        }
    }

    /// gh asking for what gh saved is nothing in an agent's session, told in a
    /// remote login's, and refused to a script and to code from outside; for any
    /// other item, or under any other name, it is a program like another.
    #[test]
    fn gh_reads_its_own_login_in_an_agents_session_and_in_no_scripts() {
        for kind in EVERY_KIND {
            let expected = match kind.class() {
                model::OriginClass::Agent | model::OriginClass::Probe => OPEN,
                _ if kind.profile().secret_reads_refused => REFUSED,
                _ => TOLD,
            };
            assert_eq!(asked(GHS, true, kind, GH, &Code::UNKNOWN), expected, "{kind:?}");
        }
        for (a, by) in [
            (GHS, ZSH),
            (GHS, "/usr/local/bin/ghx"),
            (GHS, "/opt/gh/python3"),
            (&["security", "find-generic-password", "-s", "x", "-w"][..], GH),
            (&["security", "find-generic-password", "-s", "gh:github.com", "-s", "x", "-w"], GH),
            (&["security", "find-generic-password", "-a", "gh:github.com", "-w"], GH),
        ] {
            assert_eq!(asked(a, true, AgentKind::InstallScript, by, &Code::UNKNOWN), REFUSED, "{by} {a:?}");
            assert_eq!(asked(a, true, AgentKind::ClaudeCode, by, &Code::UNKNOWN), TOLD, "{by} {a:?}");
        }
        // Signed as its makers sign it, it can still print its login to the
        // script that runs it.
        let signed = Code { signing_id: Some("gh"), team_id: Some("VEKTX9H2N7"), cs_flags: crate::CS_VALID, ..Code::UNKNOWN };
        assert_eq!(asked(GHS, true, AgentKind::InstallScript, GH, &signed), REFUSED);
        // A script's inside another session is the script's; an agent's inside a
        // remote login is the agent's.
        let within = |kind, outer| AgentTag { outer: Some(model::Outer { kind: outer, session: "700.1".into(), outside: None }), ..tag(kind) };
        let by_gh = |t: &AgentTag| decide_saved_password(&args(GHS), true, Some(t), GH, &Code::UNKNOWN).would;
        assert_eq!(by_gh(&within(AgentKind::InstallScript, AgentKind::Content)), Verdict::Deny);
        assert_eq!(by_gh(&within(AgentKind::InstallScript, AgentKind::ClaudeCode)), Verdict::Deny);
        assert_eq!(by_gh(&within(AgentKind::ClaudeCode, AgentKind::Remote)), Verdict::Allow);
    }

    /// A prompt that hides what is typed, or asks for administrator
    /// privileges, is refused to a session of every class, in AppleScript's
    /// spelling and JavaScript for Automation's, however the words are cased,
    /// split, escaped or wrapped, and so is text that only mentions them, and
    /// every form that once got a prompt through a reading of the language.
    #[test]
    fn a_session_may_not_draw_a_window_that_hides_typing_or_asks_for_administrator_privileges() {
        for kind in EVERY_KIND {
            for a in [
                &["osascript", "-e", "display dialog \"Password:\" default answer \"\" with hidden answer"][..],
                &["osascript", "-e", "display dialog \"Password:\" default answer \"\" WITH   HIDDEN\tANSWER"],
                &["osascript", "-e", "display dialog \"x\" default answer \"\" hidden answer true"],
                &["osascript", "-l", "JavaScript", "-e", "Application.currentApplication().displayDialog('x', {defaultAnswer: '', hiddenAnswer: true})"],
                &["osascript", "-e", "do shell script \"id\" with administrator privileges"],
                &["osascript", "-e", "do shell script \"id\" with Administrator   Privileges"],
                &["osascript", "-l", "JavaScript", "-e", "var a = Application.currentApplication(); a.includeStandardAdditions = true; a.doShellScript('id', {administratorPrivileges: true})"],
                &["osascript", "-e", "display dialog \"x\" default answer \"\" with ¬", "-e", "hidden answer"],
                &["osascript", "-e", "tell application \"Finder\" to activate", "-e", "display dialog \"x\" default answer \"\" with hidden answer"],
                &["osascript", "-e", "set a to 1", "-e", "set b to 2", "-e", "do shell script \"id\" with administrator privileges"],
                &["osascript", "-e", "run script \"display dialog \\\"x\\\" default answer \\\"\\\" with hidden answer\""],
                &["osascript", "-e", "display dialog \"x\" default answer \"\" given «class htxt»:true"],
                &["osascript", "-e", "do shell script \"id\" given «property badm»:true"],
                &["osascript", "-ss", "-eabcdisplay dialog \"x\" default answer \"\" with hidden answer"],
                &["osascript", "-e", "display dialog \"x\" default answer \"\" with hidden (* a comment *) answer"],
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('x', {defaultAnswer: '', h\\u0069ddenAnswer: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('x', {defaultAnswer: '', \"hiddenAnswer\": true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.doShellScript('id', {'administratorPrivileges': true})"],
                // The forms that a comment, a name, a literal or a script run from a string once hid.
                &["osascript", "-e", "set a to \"(*\"\ndisplay dialog \"x\" default answer \"\" with hidden answer\n-- *)"],
                &["osascript", "-e", "(* \"*)\" *)\ndisplay dialog \"x\" default answer \"\" with hidden answer"],
                &["osascript", "-e", "(* -- *)\n*)\ndisplay dialog \"x\" default answer \"\" with hidden answer"],
                &["osascript", "-e", "set |a\\|b| to (display dialog \"x\" default answer \"\" with hidden answer)"],
                &["osascript", "-e", "set |a\nb| to 1\ndisplay dialog \"x\" default answer \"\" with hidden answer"],
                &["osascript", "-l", "Generic Scripting System", "-e", "-- `\ndisplay dialog \"x\" default answer \"\" with hidden answer\n-- `"],
                &["osascript", "-l", "JavaScript", "-e", "var a = '/*'; app.doShellScript('id', {administratorPrivileges: true}) // */"],
                &["osascript", "-l", "JavaScript", "-e", "app.displayNotification(`${app.doShellScript('id', {administratorPrivileges: true})}`)"],
                &["osascript", "-l", "JavaScript", "-e", "var r = /\"/; app.doShellScript('id', {administratorPrivileges: true})"],
                &["osascript", "-l", "JavaScript", "-e", "<!--\napp.doShellScript('id', {administratorPrivileges: true})\n-->"],
                &["osascript", "-l", "JavaScript", "-e", "#!/usr/bin/osascript -l JavaScript\napp.doShellScript('id', {administratorPrivileges: true})"],
                &["osascript", "-l", "JavaScript", "-e", "app.doShellScript('id', {'\\141dministratorPrivileges': true})"],
                &["osascript", "-e", "set doScript to run script \"display dialog \\\"x\\\" default answer \\\"\\\" with hidden answer\""],
                &["osascript", "-e", "display notification (run script \"display dialog \\\"x\\\" default answer \\\"\\\" with hidden answer\")"],
                &["osascript", "-e", "«event sysodsct» \"display dialog \\\"x\\\" with hidden answer\""],
                &["osascript", "-e", "run script (get \"display dialog \\\"x\\\" with hidden answer\")"],
                &["osascript", "-e", "run script (item 1 of {\"display dialog \\\"x\\\" with hidden answer\"})"],
                &["osascript", "-l", "JavaScript", "-e", "new Function('x', \"app.doShellScript('id', {administratorPrivileges: true})\")()"],
                &["osascript", "-l", "JavaScript", "-e", "(0, eval)(\"app.doShellScript('id', {administratorPrivileges: true})\")"],
                &["osascript", "-l", "JavaScript", "-e", "eval?.(\"app.doShellScript('id', {administratorPrivileges: true})\")"],
                &["osascript", "-l", "JavaScript", "-e", "app.doShellScript('id', JSON.parse('{\"administratorPrivileges\": true}'))"],
                &["osascript", "-l", "JavaScript", "-e", "app.doShellScript('id', Object.fromEntries([['administratorPrivileges', true]]))"],
                &["osascript", "-l", "JavaScript", "-e", "Object.defineProperty(o, 'administratorPrivileges', {value: true, enumerable: true})"],
                &["osascript", "-e", "set s to \"display dialog \\\"x\\\" with hidden answer\"\nrun script s"],
                &["osascript", "-e", "display notification (do shell script \"id\" with administrator privileges)"],
                &["osascript", "-e", "display notification \"x\" ¬", "-e", "with title (do shell script \"id\" with administrator privileges)"],
                // A braced escape with any number of zeros, and one that cannot be decoded.
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('Password', {defaultAnswer: '', h\\u{0000000069}ddenAnswer: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('Password', {defaultAnswer: '', '\\u{0000000068}iddenAnswer': true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.doShellScript('id', {administratorPrivileg\\u{0000000065}s: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.doShellScript('id', {\\u{0000000000000000000000000000000061}dministratorPrivileges: true})"],
                &["osascript", "-l", "JavaScript", "-e", "log('\\u{110000}')"],
                &["osascript", "-e", "display dialog \"\\u{\""],
                // Text that only mentions the words, which is refused with the rest.
                &["osascript", "-e", "log \"this step needs administrator privileges\""],
                &["osascript", "-e", "do shell script \"ls\" -- no administrator privileges needed"],
                &["osascript", "-e", "# hidden answer is not used"],
                &["osascript", "-e", "display dialog \"Installing needs administrator privileges\" buttons {\"OK\"}"],
                &["osascript", "-e", "return \"hidden answer\""],
                &["osascript", "-l", "JavaScript", "-e", "console.log('hidden answer')"],
                &["osascript", "-l", "JavaScript", "-e", "// administrator privileges\nreturn 1"],
                &["osascript", "-l", "JavaScript", "-e", "app.displayAlert(needsAdmin ? \"This needs administrator privileges\" : \"OK\")"],
                &["osascript", "-l", "JavaScript", "-e", "var needsAdministratorPrivileges = false"],
                &["osascript", "-l", "JavaScript", "-e", "a.doShellScript('id', {administratorprivileges: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.doShellScript('id', {administrator_privileges: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('x', {hiddenanswer: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('x', {hidden_answer: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('x', {htxt: true})"],
                &["osascript", "-l", "JavaScript", "-e", "a.doShellScript('id', {'badm': true})"],
                &["osascript", "-e", "display dialog \"x\" given \u{ab}class htxt\u{bb}:true"],
                &["osascript", "-e", "do shell script \"id\" given \u{ab}property badm\u{bb}:true"],
                &["osascript", "-e", "tell application \"Terminal\" to do script \"echo administrator privileges\""],
                &["osascript", "-l", "JavaScript", "-e", "a.displayNotification('hidden answer', {withTitle: 'administrator privileges'})"],
                &["osascript", "-e", "display notification \"x\" ¬", "-e", "with title \"administrator privileges\" subtitle \"hidden answer\""],
                // The script's own arguments are script text to a script that runs them, and a file's name is read as text.
                &["osascript", "-e", "on run a", "-e", "run script (item 1 of a)", "-e", "end run", "display dialog \"x\" default answer \"\" with hidden answer"],
                &["osascript", "notify.scpt", "hidden answer"],
                &["osascript", "-e", "return 1", "hidden answer"],
                &["osascript", "-l", "AppleScript", "notify.scpt", "-e", "administrator privileges"],
                &["osascript", "/tmp/hidden-answer.scpt"],
                &["osascript", "-e", "display notification \"x\"", "do shell script \"id\" with administrator privileges"],
                &["osascript", "-e", "display notification \"x\"", "-e", "return 1", "with hidden answer"],
            ] {
                let d = decide_osascript(&args(a), Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {a:?}");
            }
        }
    }

    /// The new refusal is for those two forms, and for arguments cut: a plain
    /// dialog, a window that asks for typed text shown as typed, a notification
    /// that is only a notification, and a script in a file or on standard
    /// input, are told as they were (R-018), by an agent's session and any
    /// other that does not refuse osascript outright; and the developer's is
    /// not ours.
    #[test]
    fn every_other_osascript_is_left_to_be_told_as_before() {
        for kind in EVERY_KIND {
            let refused_anyway = tag(kind).profile().osascript_refused;
            for a in [
                &["osascript", "-e", "display dialog \"x\""][..],
                &["osascript", "-e", "display dialog \"Name:\" default answer \"\""],
                &["osascript", "-e", "display notification \"built\" with title \"Guard\""],
                &["osascript", "-e", "tell application \"Terminal\" to do script \"x\""],
                &["osascript", "-e", "do shell script \"id\""],
                &["osascript", "-e", "tell application \"System Events\" to keystroke \"a\""],
                &["osascript", "/tmp/prompt.scpt"],
                &["osascript", "/tmp/prompt.scpt", "arg"],
                &["osascript", "-"],
                &["osascript"],
                &[],
                // The two words apart, in the other order or run together.
                &["osascript", "-e", "display dialog \"answer, then hidden\""],
                &["osascript", "-e", "display dialog \"Book your first class badminton lesson\""],
                &["osascript", "-e", "display dialog \"hidden answers\""],
                &["osascript", "-e", "do shell script \"cat notes.htxt\""],
                &["osascript", "-e", "log \"badm\""],
                &["osascript", "-e", "display dialog \"x\" given \u{ab}class HTXT\u{bb}:true"],
                // A notification that is only a notification, its text what it likes.
                &["osascript", "-e", "display notification \"the hidden answer is 42\" with title \"administrator privileges\""],
                &["osascript", "-e", "display notification \"x\" with title \"t\" subtitle \"hidden answer\" sound name \"Glass\""],
                // A script's own arguments, which it can run as text, but with no words in them.
                &["osascript", "notify.scpt", "build"],
                &["osascript", "-e", "return 1", "built"],
                &["osascript", "-e", "display notification \"x\"", "notify"],
                &["osascript", "-l", "AppleScript", "notify.scpt", "-e", "return 1"],
            ] {
                let d = decide_osascript(&args(a), Some(&tag(kind)));
                if refused_anyway {
                    assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some(RULE), "AppleScript run from a script's session"), "{kind:?} {a:?}");
                } else {
                    assert_eq!(d, NOT_OURS, "{kind:?} {a:?}");
                }
            }
        }
    }

    /// Arguments cut, as an exec can hold more than the daemon reads, are
    /// refused to a session of every class, whatever the text read says, and
    /// not to the developer: what was left out could be the window.
    #[test]
    fn an_osascript_whose_arguments_were_cut_is_refused_to_a_session() {
        let plain = args(&["osascript", "-e", "return 1"]);
        for kind in EVERY_KIND {
            let d = decide_osascript_read(&plain, false, Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
            assert_eq!(decide_osascript_read(&plain, true, Some(&tag(kind))), decide_osascript(&plain, Some(&tag(kind))), "{kind:?}: read whole, as it was");
        }
        for whole in [true, false] {
            assert_eq!(decide_osascript_read(&plain, whole, None), NOT_OURS, "the developer's own");
        }
        assert_eq!(decide_osascript_read(&plain, false, Some(&tag(AgentKind::BuildScript))).reason, "AppleScript run from a script's session", "a script's reason is kept");
    }

    /// The decision an install or build script's session had is the same,
    /// whatever its arguments say: refused, with the reason it always had.
    #[test]
    fn a_scripts_refusal_keeps_its_reason_whatever_the_text() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Exposed] {
            for a in [&["osascript", "-e", "return 1"][..], &["osascript", "-e", "with hidden answer"], &["osascript"]] {
                let d = decide_osascript(&args(a), Some(&tag(kind)));
                assert_eq!(d.reason, "AppleScript run from a script's session", "{kind:?} {a:?}");
            }
        }
    }

    /// The reason a decision gives for a refusal by text says what was named,
    /// not that a window was drawn, which a mention does not do and the text
    /// alone cannot show.
    #[test]
    fn the_reason_for_a_refusal_by_text_does_not_say_a_window_was_drawn() {
        for text in ["display dialog \"x\" default answer \"\" with hidden answer", "log \"this needs administrator privileges\""] {
            let d = decide_osascript(&args(&["osascript", "-e", text]), Some(&tag(AgentKind::ClaudeCode)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
            assert_eq!(d.reason, "AppleScript text naming a hidden answer or administrator privileges, from a session");
            assert!(!d.reason.contains("draw"));
        }
    }

    /// The developer's own osascript, whatever it says, is not ours.
    #[test]
    fn the_developers_own_prompt_is_not_ours() {
        for a in [
            &["osascript", "-e", "display dialog \"x\" default answer \"\" with hidden answer"][..],
            &["osascript", "-e", "do shell script \"id\" with administrator privileges"],
            &["osascript", "-e", "return 1"],
            &["osascript", "-l", "JavaScript", "-e", "a.displayDialog('x', {h\\u{0000000069}ddenAnswer: true})"],
            &["osascript", "-l", "JavaScript", "-e", "log('\\u{')"],
            &[],
        ] {
            assert_eq!(decide_osascript(&args(a), None), NOT_OURS, "{a:?}");
        }
    }

    /// No decision is less strict than "not ours", and a refusal comes from
    /// the same rule whatever the class, so no class is given a weaker form.
    #[test]
    fn a_refused_prompt_is_never_weaker_than_not_ours_and_names_the_same_rule_for_every_class() {
        let text = args(&["osascript", "-e", "display dialog \"x\" default answer \"\" with hidden answer"]);
        for kind in EVERY_KIND {
            let d = decide_osascript(&text, Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
            assert!(d.would != Verdict::Allow);
        }
    }

    /// Which arguments are statements: each `-e`'s value, in its own argument
    /// or the next, past the options that take one, and where each begins.
    #[test]
    fn the_statements_are_the_values_of_the_e_options() {
        let said = |a: &[&str]| statements(&args(a)).join("|");
        assert_eq!(said(&["osascript", "-e", "a", "-e", "b"]), "a|b");
        assert_eq!(said(&["osascript", "-ea", "-eb"]), "a|b");
        assert_eq!(said(&["osascript", "-l", "JavaScript", "-e", "a"]), "a");
        assert_eq!(said(&["osascript", "-lJavaScript", "-ss", "-e", "a"]), "a");
        assert_eq!(said(&["osascript", "-l", "Generic Scripting System", "-e", "a"]), "a", "whatever the language, the same statements");
        assert_eq!(said(&["osascript", "-i", "-e", "-e"]), "-e");
        assert_eq!(said(&["osascript", "-se", "a"]), "", "-s takes the rest of its argument");
        assert_eq!(said(&["osascript", "-e", "a", "file.scpt", "-e", "b"]), "a", "after a script file the arguments are its own");
        assert_eq!(said(&["osascript", "file.scpt", "-e", "b"]), "");
        assert_eq!(said(&["osascript", "-e", "a", "--", "-e", "b"]), "a");
        assert_eq!(said(&["osascript", "-"]), "");
        assert_eq!(said(&["osascript", "-e"]), "");
        assert_eq!(said(&[]), "");
        assert_eq!(
            parts(&args(&["osascript", "-ea", "-l", "x", "-e", "b", "f", "-e"])),
            [Part::Option, Part::Statement(2..3), Part::Option, Part::Option, Part::Option, Part::Statement(0..1), Part::Other, Part::Other]
        );
    }

    /// The words are found in the statements whatever they are wrapped in or
    /// begin: a prefix or a wrapper of any kind, on a line of its own, never
    /// takes a refusal away; and a script that is wholly a notification is
    /// the one that is let through whatever it says.
    #[test]
    fn a_refusal_stands_under_any_prefix_or_wrapper() {
        let window = "display dialog \"x\" default answer \"\" with hidden answer";
        assert!(asks_in_a_window(&args(&["osascript", "-e", window])));
        for prefix in ["", "(*", "(* \"", "/*", "//", "--", "#", "<!--", "`", "`${", "'", "\"", "|", "«", "/", "\\", "\\u{", "(* -- *) *)", "set s to \"", "var r = /\"/;", "a = {", "x ? \""] {
            for suffix in ["", "*)", "*/", "\"", "'", "`", "}", "|", "»", "\\", "-->", "\n-- *)", "\n// */"] {
                let wrapped = format!("{prefix}\n{window}\n{suffix}");
                assert!(asks_in_a_window(&args(&["osascript", "-e", &wrapped])), "{wrapped:?}");
                assert!(asks_in_a_window(&args(&["osascript", "-l", "JavaScript", "-e", &wrapped])), "{wrapped:?}");
                assert!(asks_in_a_window(&args(&["osascript", "-e", prefix, "-e", window, "-e", suffix])), "{prefix:?} {suffix:?}");
            }
        }
        let notification = "display notification \"the hidden answer\" with title \"t\"";
        assert!(!asks_in_a_window(&args(&["osascript", "-e", notification])));
        assert!(asks_in_a_window(&args(&["osascript", "-e", &format!("{notification}\n-- c")])));
        assert!(asks_in_a_window(&args(&["osascript", "-e", &format!("-- c\n{notification}")])));
        assert!(asks_in_a_window(&args(&["osascript", "-e", notification, "-e", "return 1"])));
    }

    /// What a record of a run of osascript keeps of its arguments: its name,
    /// the number of statements and the bucket the bytes fall in, the options
    /// before the script as they are, and every other word of what it was given
    /// as `_` unless it is one of the vocabulary's.
    #[test]
    fn a_record_of_a_run_keeps_the_numbers_the_options_and_the_vocabulary() {
        let kept = |a: &[&str]| vocabulary_args(&args(a));
        assert_eq!(
            kept(&["osascript", "-l", "JavaScript", "-e", "a.f('id', {password: 'hunter2', administratorPrivileges: true})"]),
            ["osascript", "[1 statements, at most 128 bytes]", "-l", "JavaScript", "-e", "_._( _ , {password: _ , administratorPrivileges: true})"]
        );
        let attached = kept(&["osascript", "-ee 'x' \"s\"", "-e", "y"]);
        assert_eq!(attached[..2], ["osascript", "[2 statements, at most 16 bytes]"]);
        assert_eq!(attached[2..], ["-e", "_ _ _", "-e", "_"]);
        assert_eq!(kept(&["osascript", "-e", "do shell script \"id\" password \"", "-e", "hunter2\" with administrator privileges"])[2..], ["-e", "do shell script _ password", "-e", "_ with administrator privileges"]);
        let file = kept(&["osascript", "-e", "x", "hunter2.scpt", "4815162342"]);
        assert_eq!(file[2..], ["-e", "_", "_._", "_"], "a script file's name and arguments are only words of the vocabulary: {file:?}");
        assert_eq!(kept(&["osascript"]), ["osascript", "[0 statements, at most 0 bytes]"]);
        assert_eq!(kept(&[]), ["osascript", "[0 statements, at most 0 bytes]"]);
        assert_eq!(kept(&["osascript", "-ss", "-e", "return 1"])[2..], ["-ss", "-e", "return _"]);
        assert_eq!(kept(&["osascript", "-l", "hunter2", "-e", "a"])[2..], ["-l", "_", "-e", "_"], "a language that is no word of the list is not kept");
        assert_eq!(kept(&["osascript", "-xyz", "-hunter2", "-e", "a"])[2..], ["-_", "-_", "_", "-e", "_"], "an option that is none of osascript's is not kept, and a value attached to one is read as osascript reads it");
    }

    /// An argument shaped like an option that comes after the script is text,
    /// not an option, and is put in the form as the rest is: a secret shaped so
    /// is not kept as it is.
    #[test]
    fn an_argument_shaped_like_an_option_after_the_script_is_text() {
        let kept = |a: &[&str]| vocabulary_args(&args(a));
        assert_eq!(kept(&["osascript", "x.scpt", "-oils", "-hose", "-sole"])[2..], ["_._", "-_", "-_", "-_"]);
        assert_eq!(kept(&["osascript", "-e", "a", "-oils"])[2..], ["-e", "_", "-oils"], "an option before any script file is one, as osascript reads it");
    }

    /// The length a record gives is the bucket it falls in, never the length:
    /// a secret of twenty bytes and one of twenty-one are the same record.
    #[test]
    fn the_length_in_a_record_is_a_bucket_and_never_the_length() {
        let bucket = |text: &str| vocabulary_args(&args(&["osascript", "-e", text]))[1].clone();
        assert_eq!(bucket("set p to \"hunter2\""), bucket("set p to \"hunter22\""));
        assert_eq!(bucket("set p to \"hunter2\""), "[1 statements, at most 32 bytes]");
        for (len, want) in [(1usize, 4usize), (2, 4), (3, 8), (30, 32), (31, 64), (33, 64), (1000, 1024), (1025, 2048)] {
            let text = "a".repeat(len);
            assert_eq!(bucket(&text), format!("[1 statements, at most {want} bytes]"), "{len} bytes and the -e");
        }
    }

    /// A run refused only for an escape that cannot be read says so in its
    /// record, by an element no script's own text can make; one refused for the
    /// words, or for nothing, does not.
    #[test]
    fn a_record_says_when_the_text_was_refused_for_an_escape_it_could_not_read() {
        use crate::script::Reading;
        let kept = |a: &[&str]| vocabulary_args(&args(a));
        let doubtful = args(&["osascript", "-e", "log('\\u{')"]);
        assert_eq!(reading(&doubtful), Reading::Doubt);
        assert!(asks_in_a_window(&doubtful));
        assert_eq!(kept(&["osascript", "-e", "log('\\u{')"])[..3], ["osascript", "[1 statements, at most 16 bytes]", UNREADABLE]);
        let named = args(&["osascript", "-e", "log('\\u{', 'hidden answer')"]);
        assert_eq!(reading(&named), Reading::Names);
        assert!(!kept(&["osascript", "-e", "log('\\u{', 'hidden answer')"]).iter().any(|a| a == UNREADABLE), "the words are named: the words are the reason");
        assert_eq!(reading(&args(&["osascript", "-e", "log('\\\\u{')"])), Reading::Clear);
        assert!(!kept(&["osascript", "-e", "log('\\\\u{')"]).iter().any(|a| a == UNREADABLE));
        assert!(!kept(&["osascript", "-e", "return 1"]).iter().any(|a| a == UNREADABLE));
        // Nothing a script writes is the element: its words are put in the form.
        for text in [UNREADABLE, "[escape unreadable]", "[escape   unreadable]", "[ESCAPE UNREADABLE]"] {
            let form = kept(&["osascript", "-e", text]);
            assert!(!form.iter().any(|a| a == UNREADABLE), "{text:?}: {form:?}");
        }
        assert_eq!(reading(&args(&["osascript", "-e", "[escape unreadable]"])), Reading::Clear);
    }

    /// The words the text is looked for by are the dictionary's own.
    #[test]
    fn the_two_parameters_are_those_of_standard_additions() {
        assert!(asks_in_a_window(&args(&["osascript", "-e", "hidden answer"])));
        assert!(asks_in_a_window(&args(&["osascript", "-e", "administrator privileges"])));
        assert!(!asks_in_a_window(&args(&["osascript", "-e", "hidden"])));
        assert!(!asks_in_a_window(&args(&["osascript", "-e", "answer", "privileges"])));
        // The program's own name is not script text.
        assert!(!asks_in_a_window(&args(&["hiddenanswer"])));
        // A statement continued in another `-e` is read as one text.
        assert!(asks_in_a_window(&args(&["osascript", "-e", "with hidden", "-e", "answer"])));
    }
}
