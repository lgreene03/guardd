//! What a command does to who may use a file and to how a file looks: its mode,
//! its owner, its access list, its times and whether it is shown.

use super::acts::operands;
use super::{Ran, last, program};
use crate::tools::Class;

/// Each short option of `args` up to `--`, with its value where it is one of
/// `takes`: the rest of its own argument, or the next one.
pub(super) fn options<'a>(args: &'a [String], takes: &str) -> Vec<(char, &'a str)> {
    let mut found = Vec::new();
    let mut it = args.iter().map(String::as_str).take_while(|a| *a != "--");
    while let Some(a) = it.next() {
        let Some(letters) = a.strip_prefix('-').filter(|l| !l.starts_with('-')) else { continue };
        for (at, letter) in letters.char_indices() {
            if takes.contains(letter) {
                let own = &letters[at + letter.len_utf8()..];
                found.push((letter, if own.is_empty() { it.next().unwrap_or_default() } else { own }));
                break;
            }
            found.push((letter, ""));
        }
    }
    found
}

/// `name`, or the name of Homebrew's coreutils without their `g`.
fn plain(name: &str) -> &str {
    match name {
        "gchmod" => "chmod",
        "gchown" => "chown",
        "gchgrp" => "chgrp",
        "gtouch" => "touch",
        "ginstall" => "install",
        n => n,
    }
}

/// What a mode leaves a file with, as far as the mode says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Gives {
    /// A set-user-ID or set-group-ID bit.
    set_id: bool,
    /// Writing by every account.
    open: bool,
}

/// A mode as `chmod(1)` reads it: octal, or clauses whose every operation is
/// made in turn. One that names no account leaves out what the umask does, as
/// writing by others is.
fn gives(mode: &str) -> Gives {
    let octal = mode.trim_start_matches(['+', '=']);
    if !octal.is_empty() && octal.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let bits = u32::from_str_radix(octal, 8).unwrap_or(0);
        return Gives { set_id: bits & 0o6000 != 0, open: bits & 0o002 != 0 };
    }
    let mut g = Gives::default();
    for clause in mode.split(',') {
        let (who, mut rest) = clause.split_at(clause.find(['+', '-', '=']).unwrap_or(clause.len()));
        let names = |l: char| who.contains(l) || who.contains('a');
        let (own, others) = (who.is_empty() || names('u') || names('g'), names('o'));
        while let Some(op) = rest.chars().next() {
            let to = rest[1..].find(['+', '-', '=']).map_or(rest.len(), |at| at + 1);
            let given = &rest[1..to];
            rest = &rest[to..];
            // `o=u` gives others what the owner has, and that is writing.
            let (sets, writes) = (given.contains('s'), given.contains(['w', 'u']));
            if op == '-' {
                g.set_id &= !(sets && own);
                g.open &= !(writes && (others || who.is_empty()));
                continue;
            }
            let whole = who.is_empty() || (names('u') && names('g'));
            g.set_id = (sets && own) || (g.set_id && !(op == '=' && whole));
            g.open = (writes && others) || (g.open && !(op == '=' && (others || who.is_empty())));
        }
    }
    g
}

/// The mode `chmod` is given. GNU's takes one that starts with a dash too, and
/// `-R` and the others are letters no mode has.
fn mode_of(args: &[String]) -> Option<&str> {
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        match a.strip_prefix('-') {
            Some("-") => return it.next(),
            Some(long) if long.starts_with("-reference") => return None,
            Some(letters) if !letters.starts_with(|c: char| "rwxXstugoa,+=".contains(c) || c.is_ascii_digit()) => {}
            _ => return Some(a),
        }
    }
    None
}

/// Whether macOS's `chmod` is given what changes an access list: `+a`, `-a`,
/// `=a` and their forms, or one of the letters that clear or replace one.
fn changes_a_list(args: &[String]) -> bool {
    let word = |a: &str| ["+a", "-a", "=a"].iter().any(|w| a.strip_prefix(w).is_some_and(|r| matches!(r, "" | "#" | "i" | "i#")));
    let letters = |a: &str| a.strip_prefix('-').is_some_and(|l| l.contains(['E', 'N', 'i', 'I']) && l.chars().all(|c| "fhvRHLPENiI".contains(c)));
    args.iter().find(|a| !a.starts_with('-') || word(a) || letters(a)).is_some_and(|a| word(a) || letters(a))
}

/// The mode `install` gives what it puts in place, and whether that is a folder.
fn installs(args: &[String]) -> (Gives, bool) {
    // `-D` and `-T` take a value in macOS's alone; GNU's `-Dm755` is common.
    let given = options(args, "BfghlMmot");
    let long = args.iter().enumerate().find_map(|(i, a)| match a.as_str() {
        "--mode" => args.get(i + 1).map(String::as_str),
        a => a.strip_prefix("--mode="),
    });
    let mode = given.iter().rev().find(|(l, _)| *l == 'm').map(|(_, v)| *v).or(long);
    (mode.map(gives).unwrap_or_default(), given.iter().any(|(l, _)| *l == 'd') || args.iter().any(|a| a == "--directory"))
}

/// Whether `setcap` gives a file a capability: `cap_net_raw+ep`, `=ep`, or what
/// its standard input says. `-r` takes them all away and `-v` only compares.
fn gives_a_capability(args: &[String]) -> bool {
    let gives = |a: &str| a == "-" || (!a.starts_with('/') && a.split(['=', '+']).skip(1).any(|f| f.starts_with(['e', 'i', 'p'])));
    !args.iter().any(|a| a == "-v") && args.iter().filter(|a| !a.starts_with('-') || *a == "-").any(|a| gives(a))
}

fn lets_others_rights(name: &str, args: &[String]) -> bool {
    match name {
        "chmod" => !changes_a_list(args) && mode_of(args).is_some_and(|m| gives(m).set_id),
        // On a folder, set-group-ID only says what group new files have.
        "install" => matches!(installs(args), (g, false) if g.set_id),
        "setcap" => gives_a_capability(args),
        _ => false,
    }
}

fn opens_to_all(name: &str, args: &[String]) -> bool {
    match name {
        "chmod" => !changes_a_list(args) && mode_of(args).is_some_and(|m| gives(m).open),
        "install" => installs(args).0.open,
        _ => false,
    }
}

/// The flags macOS's `chflags` is given: words, or a number in octal.
fn flags(args: &[String]) -> &str {
    args.iter().find(|a| !a.starts_with('-')).map_or("", String::as_str)
}

/// `UF_HIDDEN`, as macOS's `stat.h` numbers it.
const HIDDEN: u32 = 0o100_000;

fn octal(flags: &str) -> Option<u32> {
    u32::from_str_radix(flags, 8).ok()
}

fn changes_access(name: &str, args: &[String]) -> bool {
    match name {
        "chmod" => changes_a_list(args),
        // The marks that keep a file from being changed or cut, set or taken off.
        "chflags" => match octal(flags(args)) {
            Some(n) => n != HIDDEN,
            None => flags(args).split(',').any(|f| {
                let f = f.to_ascii_lowercase();
                let f = f.strip_prefix("no").unwrap_or(&f);
                matches!(f, "schg" | "schange" | "simmutable" | "uchg" | "uchange" | "uimmutable" | "sappnd" | "sappend" | "uappnd" | "uappend" | "restricted" | "sunlnk" | "uunlnk")
            }),
        },
        "chattr" => args.iter().any(|a| a.starts_with('=') || (a.starts_with(['+', '-']) && !a.starts_with("--") && a.contains(['i', 'a']))),
        "setfacl" => {
            const LONG: [&str; 8] = ["--modify", "--remove", "--set", "--restore", "--modify-file", "--remove-all", "--remove-default", "--set-file"];
            let long = |a: &str| LONG.contains(&a.split('=').next().unwrap_or_default());
            !args.iter().any(|a| a == "--test") && (options(args, "mMxX").iter().any(|(l, _)| "mMxXbk".contains(*l)) || args.iter().any(|a| long(a)))
        }
        _ => false,
    }
}

/// Whether `touch` is given a first word that is a time, as its oldest form
/// takes one: `MMDDhhmm`, with a year after it or not.
fn an_old_time(given: &[&str]) -> bool {
    let [time, _, ..] = given else { return false };
    let part = |at: usize| time.get(at..at + 2).and_then(|p| p.parse::<u32>().ok());
    matches!(time.len(), 8 | 10)
        && time.bytes().all(|b| b.is_ascii_digit())
        && matches!((part(0), part(2), part(4), part(6)), (Some(1..=12), Some(1..=31), Some(0..=23), Some(0..=59)))
}

fn sets_a_time(name: &str, args: &[String]) -> bool {
    match name {
        "touch" => {
            // GNU's takes any start of a long option's name that is only one's.
            let long = |a: &String| a.starts_with("--d") || a.starts_with("--r");
            options(args, "dtrA").iter().any(|(l, _)| "dtrA".contains(*l)) || args.iter().take_while(|a| *a != "--").any(long) || an_old_time(&operands(args, "dtrA", &["--time"]))
        }
        "SetFile" => options(args, "acdmt").iter().any(|(l, _)| matches!(l, 'd' | 'm')),
        "debugfs" => options(args, "bsfRdz").iter().filter(|(l, _)| *l == 'R').any(|(_, asked)| {
            let mut words = asked.split_whitespace();
            matches!(words.next(), Some("set_inode_field" | "sif")) && words.nth(1).is_some_and(|f| ["atime", "mtime", "ctime", "crtime"].iter().any(|t| f.starts_with(t)))
        }),
        _ => false,
    }
}

fn hides(name: &str, args: &[String]) -> bool {
    match name {
        "chflags" => octal(flags(args)).map_or_else(|| flags(args).split(',').any(|f| f.eq_ignore_ascii_case("hidden")), |n| n & HIDDEN != 0),
        "SetFile" => options(args, "acdmt").iter().any(|(l, v)| *l == 'a' && v.contains('V')),
        _ => false,
    }
}

/// Whether a command run as root gives a file to an account, or a group, that
/// is not root's. Without root the system lets a session give a file to no
/// other account, and to no group but its own.
pub fn gives_away(r: &Ran<'_>, root: bool) -> bool {
    let (name, args) = program(r);
    // macOS keeps the two in one file, which goes by the name it is given.
    let started = plain(r.args.first().map_or("", |a| last(a)));
    let name = match plain(name) {
        "chown" | "chgrp" if matches!(started, "chown" | "chgrp") => started,
        n => n,
    };
    if !root || !matches!(name, "chown" | "chgrp") {
        return false;
    }
    if args.iter().any(|a| a.starts_with("--reference")) {
        return true;
    }
    let given = operands(args, "", &["--from"]).first().copied().unwrap_or_default();
    let (owner, group) = if name == "chgrp" { ("", given) } else { given.split_once(':').unwrap_or((given, "")) };
    let roots = |n: &str| matches!(n.trim_start_matches('+'), "" | "root" | "0" | "wheel");
    !roots(owner) || !roots(group)
}

/// Whether a program of this name has arguments worth reading here.
pub(super) fn by_arguments(name: &str) -> bool {
    matches!(plain(name), "chmod" | "chown" | "chgrp" | "touch" | "install" | "setcap" | "chflags" | "chattr" | "setfacl" | "SetFile" | "debugfs")
}

/// Each kind here that a command is.
pub(super) fn kinds(name: &str, args: &[String]) -> impl Iterator<Item = Class> {
    let name = plain(name);
    [
        (Class::SetIdGiven, lets_others_rights(name, args)),
        (Class::OpenToAll, opens_to_all(name, args)),
        (Class::AccessChanged, changes_access(name, args)),
        (Class::TimeSet, sets_a_time(name, args)),
        (Class::HiddenMark, hides(name, args)),
    ]
    .into_iter()
    .filter_map(|(class, is)| is.then_some(class))
}

#[cfg(test)]
mod tests {
    use super::super::tests::each_is;
    use super::*;

    /// T1548.001: a set-ID bit, in octal and by letters, and a capability.
    #[test]
    fn a_set_id_bit_or_a_capability_given_is_told() {
        each_is(
            Class::SetIdGiven,
            &[
                &["chmod", "u+s", "x"],
                &["chmod", "+s", "x"],
                &["chmod", "g+s", "x"],
                &["chmod", "ug+sx", "x"],
                &["chmod", "a+rx,u+s", "x"],
                &["chmod", "u=rwxs,go=rx", "x"],
                &["chmod", "4755", "x"],
                &["chmod", "04755", "x"],
                &["chmod", "2755", "x"],
                &["chmod", "6711", "x"],
                &["chmod", "+4000", "x"],
                &["chmod", "-R", "--", "u+s", "x"],
                &["chmod", "-Rv", "4755", "x"],
                &["chmod", "--verbose", "4755", "x"],
                &["chmod", "u-s+s", "x"],
                &["gchmod", "u+s", "x"],
                &["busybox", "chmod", "u+s", "x"],
                &["install", "-m", "4755", "a", "b"],
                &["install", "-m4755", "a", "b"],
                &["install", "-Dm4755", "a", "b"],
                &["install", "-o", "root", "-m", "u+s,a+rx", "a", "b"],
                &["install", "--mode=4755", "a", "b"],
                &["install", "--mode", "4755", "a", "b"],
                &["setcap", "cap_setuid+ep", "x"],
                &["setcap", "cap_net_raw,cap_net_admin=eip", "x"],
                &["setcap", "-q", "-n", "0", "=ep", "x"],
                &["setcap", "-", "x"],
            ],
            &[
                &["chmod", "+x", "x"],
                &["chmod", "755", "x"],
                &["chmod", "00755", "x"],
                &["chmod", "u-s", "x"],
                &["chmod", "-s", "x"],
                &["chmod", "u+s,u-s", "x"],
                &["chmod", "o+s", "x"],
                &["chmod", "-4000", "x"],
                &["chmod", "755", "4755"],
                &["chmod", "--reference=a", "4755"],
                &["chmod"],
                &["install", "-d", "-m", "2775", "x"],
                &["install", "-m", "755", "4755", "b"],
                &["install", "-g", "4755", "a", "b"],
                &["setcap", "-r", "x"],
                &["setcap", "-v", "cap_setuid+ep", "x"],
                &["setcap", "cap_setuid-ep", "x"],
                &["getcap", "-r", "/"],
            ],
        );
    }

    /// T1222.002: a file every account may write to.
    #[test]
    fn a_file_opened_to_every_accounts_writing_is_told() {
        each_is(
            Class::OpenToAll,
            &[
                &["chmod", "777", "x"],
                &["chmod", "0777", "x"],
                &["chmod", "666", "x"],
                &["chmod", "-R", "777", "x"],
                &["chmod", "1777", "x"],
                &["chmod", "o+w", "x"],
                &["chmod", "a+w", "x"],
                &["chmod", "ugo+rwx", "x"],
                &["chmod", "a=rw", "x"],
                &["chmod", "u+x,o+w", "x"],
                &["chmod", "go=u", "x"],
                &["chmod", "-f", "--", "o+w", "x"],
                &["install", "-m", "0666", "a", "b"],
                &["install", "-dm777", "x"],
            ],
            &[
                &["chmod", "+x", "x"],
                &["chmod", "a+x", "x"],
                &["chmod", "+w", "x"],
                &["chmod", "u+w", "x"],
                &["chmod", "g+w", "x"],
                &["chmod", "644", "x"],
                &["chmod", "0755", "x"],
                &["chmod", "700", "x"],
                &["chmod", "600", "x"],
                &["chmod", "775", "x"],
                &["chmod", "a+rX", "x"],
                &["chmod", "-R", "a-w", "x"],
                &["chmod", "-w", "x"],
                &["chmod", "go-w", "x"],
                &["chmod", "o-w", "x"],
                &["chmod", "go=u-w", "x"],
                &["chmod", "a=rwx,o-w", "x"],
                &["chmod", "a=rwx,o=rx", "x"],
                &["chmod", "u+rwx,go+rx", "x"],
                &["chmod", "--help"],
                &["chmod", "644", "777"],
                &["install", "-c", "-m", "644", "a", "b"],
                &["install", "-m755", "a", "b"],
                &["install", "a", "b"],
                &["install", "-d", "x"],
            ],
        );
    }

    /// T1222.002: an access list, and the marks that keep a file as it is.
    #[test]
    fn a_change_of_an_access_list_or_a_lock_is_told() {
        each_is(
            Class::AccessChanged,
            &[
                &["chmod", "+a", "guest allow write", "x"],
                &["chmod", "-R", "+a#", "2", "guest allow read", "x"],
                &["chmod", "-a", "guest deny read", "x"],
                &["chmod", "-a#", "1", "x"],
                &["chmod", "=a#", "1", "guest allow read", "x"],
                &["chmod", "+ai", "guest allow read", "x"],
                &["chmod", "-N", "x"],
                &["chmod", "-RN", "x"],
                &["chmod", "-E", "x"],
                &["chflags", "uchg", "x"],
                &["chflags", "-R", "nouchg", "x"],
                &["chflags", "-h", "nodump,schg", "x"],
                &["chflags", "-R", "0", "x"],
                &["chattr", "+i", "x"],
                &["chattr", "-i", "x"],
                &["chattr", "-R", "-ia", "x"],
                &["chattr", "+Ca", "x"],
                &["chattr", "=", "x"],
                &["setfacl", "-m", "u:guest:rw", "x"],
                &["setfacl", "-Rm", "u:guest:rw", "x"],
                &["setfacl", "-b", "x"],
                &["setfacl", "-d", "-x", "u:guest", "x"],
                &["setfacl", "--modify=u:guest:rw", "x"],
                &["setfacl", "--restore", "acls"],
            ],
            &[
                &["chmod", "-C", "x"],
                &["chmod", "-v", "644", "x"],
                &["chmod", "644", "-N"],
                &["chflags", "nohidden", "x"],
                &["chflags", "nodump", "x"],
                &["chattr", "+C", "x"],
                &["chattr", "-R", "-V", "+C", "x"],
                &["lsattr", "-a", "x"],
                &["setfacl", "--test", "-m", "u:guest:rw", "x"],
                &["setfacl", "--help"],
                &["getfacl", "-R", "x"],
                &["ls", "-le", "x"],
            ],
        );
    }

    /// T1222.002: a file given to another account or group, by root, as macOS's
    /// one file for both is started too. A session that is not root can give a
    /// file to no other account.
    #[test]
    fn a_file_given_to_another_account_is_told_of_root() {
        let given = |path: &str, line: &[&str], root| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            gives_away(&Ran { path, args: &args, script: None, history_off: false }, root)
        };
        for (path, line) in [
            ("/usr/bin/chown", &["chown", "nobody", "x"][..]),
            ("/usr/bin/chown", &["chown", "-R", "node:node", "/app"]),
            ("/usr/bin/chown", &["chown", ":staff", "x"]),
            ("/usr/bin/chown", &["chown", "501", "x"]),
            ("/usr/bin/chown", &["chown", "-h", "--", "nobody", "x"]),
            ("/usr/bin/chown", &["chown", "--from", "root", "nobody", "x"]),
            ("/usr/bin/chown", &["chown", "--reference=a", "x"]),
            ("/usr/bin/chgrp", &["chgrp", "-R", "staff", "x"]),
            ("/usr/sbin/chown", &["chgrp", "staff", "x"]),
            ("/usr/bin/chgrp", &["chown", "nobody:wheel", "x"]),
            ("/opt/homebrew/bin/gchown", &["gchown", "nobody", "x"]),
        ] {
            assert!(given(path, line, true) && !given(path, line, false), "{line:?}");
        }
        for (path, line) in [
            ("/usr/bin/chown", &["chown", "root:root", "x"][..]),
            ("/usr/sbin/chown", &["chown", "-R", "0:wheel", "x"]),
            ("/usr/bin/chown", &["chown", "root", "nobody"]),
            ("/usr/bin/chgrp", &["chgrp", "root", "x"]),
            ("/usr/bin/chown", &["chown", "--help"]),
            ("/usr/bin/ls", &["ls", "nobody"]),
        ] {
            assert!(!given(path, line, true), "{line:?}");
        }
    }

    /// T1070.006: a time a file is given, and not now.
    #[test]
    fn a_time_given_to_a_file_is_told() {
        each_is(
            Class::TimeSet,
            &[
                &["touch", "-t", "202001010000", "x"],
                &["touch", "-t202001010000", "x"],
                &["touch", "-acmt", "202001010000", "x"],
                &["touch", "-d", "2 years ago", "x"],
                &["touch", "-r", "/bin/ls", "x"],
                &["touch", "-c", "-r/bin/ls", "x"],
                &["touch", "-A", "-010000", "x"],
                &["touch", "x", "-d", "@0"],
                &["touch", "--date=@0", "x"],
                &["touch", "--date", "@0", "x"],
                &["touch", "--reference=/bin/ls", "x"],
                &["touch", "--ref", "/bin/ls", "x"],
                &["touch", "0101000020", "x"],
                &["touch", "-c", "01010000", "x"],
                &["gtouch", "-d", "@0", "x"],
                &["busybox", "touch", "-d", "@0", "x"],
                &["SetFile", "-d", "01/01/2020", "x"],
                &["SetFile", "-P", "-m", "01/01/2020", "x"],
                &["debugfs", "-w", "-R", "set_inode_field /x mtime 20200101000000", "/dev/x"],
                &["debugfs", "-w", "-R", "sif <12> crtime 20200101000000", "/dev/x"],
            ],
            &[
                &["touch", "x"],
                &["touch", "-c", "x"],
                &["touch", "-am", "x"],
                &["touch", "--no-create", "x"],
                &["touch", "--", "-t", "-d"],
                &["touch", "20240101", "20240102"],
                &["touch", "01010000"],
                &["touch", "build.stamp", "configure", "conftest.file"],
                &["touch", "--help"],
                &["SetFile", "-a", "C", "x"],
                &["SetFile", "-t", "APPL", "-c", "dm", "x"],
                &["debugfs", "-R", "stat /x", "/dev/x"],
                &["debugfs", "-w", "-R", "set_inode_field /x mode 0100644", "/dev/x"],
                &["GetFileInfo", "-d", "x"],
            ],
        );
    }

    /// T1564.001: a file the Finder is told not to show.
    #[test]
    fn a_file_marked_hidden_is_told() {
        each_is(
            Class::HiddenMark,
            &[&["chflags", "hidden", "x"], &["chflags", "-R", "nodump,hidden", "x"], &["chflags", "100000", "x"], &["SetFile", "-a", "V", "x"], &["SetFile", "-aCV", "x"]],
            &[&["chflags", "nohidden", "x"], &["SetFile", "-a", "v", "x"], &["SetFile", "-a", "C", "V"], &["chflags", "nodump", "hidden"]],
        );
    }

    /// A clause is read as `chmod` reads it, one operation after another.
    #[test]
    fn a_mode_is_read_in_turn() {
        let is = |set_id, open| Gives { set_id, open };
        for (mode, want) in [
            ("6777", is(true, true)),
            ("u=s,g=rx", is(true, false)),
            ("u+s,a=rx", is(false, false)),
            ("o+w=r", is(false, false)),
            ("o+w,g+x", is(false, true)),
            ("", is(false, false)),
            ("=", is(false, false)),
            ("é+w", is(false, false)),
            ("o+é", is(false, false)),
            ("77777777777777777777", is(false, false)),
        ] {
            assert_eq!(gives(mode), want, "{mode:?}");
        }
    }
}
