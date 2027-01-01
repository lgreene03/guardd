//! What a command does to who may use a file and to how a file looks: its mode,
//! its owner, its access list, its times and whether it is shown; and to the
//! clock those times come from.

use super::acts::{given_to, operands, short_value};
use super::{Ran, from_root, inline_code, is_python, last, own, program, short};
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
        "gdate" => "date",
        n => n,
    }
}

/// What a mode leaves a file with, as far as the mode says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Gives {
    /// The set-user-ID bit.
    user: bool,
    /// The set-group-ID bit.
    group: bool,
    /// Writing by every account.
    open: bool,
    /// The sticky bit, by which a shared folder's files are their owners' alone
    /// to remove.
    sticky: bool,
}

impl Gives {
    fn of(bits: u32) -> Gives {
        Gives { user: bits & 0o4000 != 0, group: bits & 0o2000 != 0, open: bits & 0o002 != 0, sticky: bits & 0o1000 != 0 }
    }

    fn classes(self) -> impl Iterator<Item = Class> {
        // A file given both bits is told by the one that gives the most.
        [(Class::SetIdGiven, self.user), (Class::SetGroupGiven, self.group && !self.user), (Class::OpenToAll, self.open && !self.sticky)].into_iter().filter_map(|(class, is)| is.then_some(class))
    }
}

/// A mode as `chmod(1)` reads it: octal, or clauses whose every operation is
/// made in turn. One that names no account leaves out what the umask does, as
/// writing by others is.
fn gives(mode: &str) -> Gives {
    let octal = mode.trim_start_matches(['+', '=']);
    if !octal.is_empty() && octal.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Gives::of(u32::from_str_radix(octal, 8).unwrap_or(0));
    }
    let mut g = Gives::default();
    for clause in mode.split(',') {
        let (who, mut rest) = clause.split_at(clause.find(['+', '-', '=']).unwrap_or(clause.len()));
        let names = |l: char| who.is_empty() || who.contains([l, 'a']);
        // By name alone, since the umask keeps others' writing from the rest.
        let others = !who.is_empty() && names('o');
        while let Some(op) = rest.chars().next() {
            let to = rest[1..].find(['+', '-', '=']).map_or(rest.len(), |at| at + 1);
            let given = &rest[1..to];
            rest = &rest[to..];
            // `o=u` gives others what the owner has, and that is writing.
            let (sets, writes, sticks) = (given.contains('s'), given.contains(['w', 'u']), given.contains('t'));
            let turn = |bit: &mut bool, named: bool, holds: bool, adds: bool| match op {
                '-' => *bit &= !(named && holds),
                _ => *bit = (adds && holds) || (*bit && !(op == '=' && named)),
            };
            turn(&mut g.user, names('u'), sets, names('u'));
            turn(&mut g.group, names('g'), sets, names('g'));
            turn(&mut g.open, names('o'), writes, others);
            turn(&mut g.sticky, names('o'), sticks, names('o'));
        }
    }
    g
}

/// The file whose mode `chmod` is told to copy, by GNU's `--reference` or a
/// start of it.
fn copied_from(args: &[String]) -> Option<&str> {
    args.iter().take_while(|a| *a != "--").enumerate().find_map(|(i, a)| {
        let (name, own) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        name.starts_with("--ref").then(|| own.or_else(|| args.get(i + 1).map(String::as_str)))?
    })
}

/// The mode `chmod` is given. GNU's takes one that starts with a dash too, and
/// `-R` and the others are letters no mode has.
fn mode_of(args: &[String]) -> Option<&str> {
    if copied_from(args).is_some() {
        return None;
    }
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        match a.strip_prefix('-') {
            Some("-") => return it.next(),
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
    // GNU's takes any start of a long option's name that is only one's.
    let long = args.iter().enumerate().filter(|(_, a)| a.starts_with("--m")).filter_map(|(i, a)| a.split_once('=').map(|(_, v)| v).or_else(|| args.get(i + 1).map(String::as_str))).next_back();
    let mode = given.iter().rev().find(|(l, _)| *l == 'm').map(|(_, v)| *v).or(long);
    (mode.map(gives).unwrap_or_default(), given.iter().any(|(l, _)| *l == 'd') || args.iter().any(|a| a == "--directory"))
}

/// Whether `setcap` gives a file a capability: `cap_net_raw+ep`, `=ep`, or what
/// its standard input says. `-r` takes them all away and `-v` only compares.
fn gives_a_capability(args: &[String]) -> bool {
    let gives = |a: &str| a == "-" || (!a.starts_with('/') && a.split(['=', '+']).skip(1).any(|f| f.starts_with(['e', 'i', 'p'])));
    !args.iter().any(|a| a == "-v") && args.iter().filter(|a| !a.starts_with('-') || *a == "-").any(|a| gives(a))
}

/// What the mode a command gives a file leaves it with.
fn by_mode(name: &str, args: &[String]) -> Gives {
    match name {
        "chmod" if !changes_a_list(args) => mode_of(args).map(gives).unwrap_or_default(),
        // On a folder, a set-ID bit only says what group new files have.
        "install" => match installs(args) {
            (g, true) => Gives { user: false, group: false, ..g },
            (g, false) => g,
        },
        _ => Gives::default(),
    }
}

fn a_capability(name: &str, args: &[String]) -> bool {
    match name {
        "setcap" => gives_a_capability(args),
        "setfattr" => options(args, "nvx").contains(&('n', "security.capability")) || args.windows(2).any(|w| w[0] == "--name" && w[1] == "security.capability") || args.iter().any(|a| a == "--name=security.capability"),
        _ => false,
    }
}

/// What a file is, among the bits of its mode, and a folder and a link there.
const KIND: u32 = 0o170_000;
const FOLDER: u32 = 0o040_000;
const LINK: u32 = 0o120_000;

/// The most files whose modes are asked for one command.
const ASKED: usize = 16;

/// What `chmod --reference` copies to a file, `mode` giving the mode of the file
/// at a path from `/`, and `cwd` the folder the program was started in. A link's
/// own mode says nothing of the file it leads to, which `chmod` copies from.
pub fn copies_a_mode(r: &Ran<'_>, cwd: Option<&str>, mode: impl Fn(&str) -> Option<u32>) -> Vec<Class> {
    let (name, args) = program(r);
    let from = if plain(name) == "chmod" { copied_from(args) } else { None };
    from.and_then(|f| mode(&from_root(f, cwd)?)).filter(|m| m & KIND != LINK).map(|m| Gives::of(m).classes().collect()).unwrap_or_default()
}

/// Whether a set-group-ID bit is given to folders alone, and not to what is in
/// them: it then says only what group new files there have.
pub fn groups_only_folders(r: &Ran<'_>, cwd: Option<&str>, mode: impl Fn(&str) -> Option<u32>) -> bool {
    let (name, args) = program(r);
    let all = |a: &String| short(a, 'R') || a.starts_with("--rec");
    if plain(name) != "chmod" || args.iter().any(all) {
        return false;
    }
    let Some(given) = mode_of(args).filter(|m| gives(m).group) else { return false };
    let files: Vec<&str> = operands(args, "", &[]).into_iter().skip_while(|a| *a != given).skip(1).collect();
    (1..=ASKED).contains(&files.len()) && files.iter().all(|f| from_root(f, cwd).and_then(|f| mode(&f)).is_some_and(|m| m & KIND == FOLDER))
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

/// The marks that keep a file from being changed or cut, set or taken off.
fn changes_a_lock(name: &str, args: &[String]) -> bool {
    match name {
        "chflags" => match octal(flags(args)) {
            Some(n) => n != HIDDEN,
            None => flags(args).split(',').any(|f| {
                let f = f.to_ascii_lowercase();
                let f = f.strip_prefix("no").unwrap_or(&f);
                matches!(f, "schg" | "schange" | "simmutable" | "uchg" | "uchange" | "uimmutable" | "sappnd" | "sappend" | "uappnd" | "uappend" | "restricted" | "sunlnk" | "uunlnk")
            }),
        },
        "SetFile" => options(args, "acdmt").iter().any(|(l, v)| *l == 'a' && v.contains(['L', 'l'])),
        "chattr" => args.iter().any(|a| a.starts_with('=') || (a.starts_with(['+', '-']) && !a.starts_with("--") && a.contains(['i', 'a']))),
        _ => false,
    }
}

fn changes_an_access_list(name: &str, args: &[String]) -> bool {
    match name {
        "chmod" => changes_a_list(args),
        "setfacl" => {
            const LONG: [&str; 8] = ["--modify", "--remove", "--set", "--restore", "--modify-file", "--remove-all", "--remove-default", "--set-file"];
            let long = |a: &str| a.split('=').next().is_some_and(|a| a.len() > 4 && LONG.iter().any(|l| l.starts_with(a)));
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
            let now = |v: &str| ["now", "today"].iter().any(|n| v.trim().eq_ignore_ascii_case(n));
            let long = |a: &String| (a.starts_with("--d") && !a.split_once('=').is_some_and(|(_, v)| now(v))) || a.starts_with("--r");
            options(args, "dtrA").iter().any(|(l, v)| "trA".contains(*l) || (*l == 'd' && !now(v))) || args.iter().take_while(|a| *a != "--").any(long) || an_old_time(&operands(args, "dtrA", &["--time"]))
        }
        "SetFile" => options(args, "acdmt").iter().any(|(l, _)| matches!(l, 'd' | 'm')),
        "debugfs" => options(args, "bsfRdz").iter().filter(|(l, _)| *l == 'R').any(|(_, asked)| {
            let mut words = asked.split_whitespace();
            matches!(words.next(), Some("set_inode_field" | "sif")) && words.nth(1).is_some_and(|f| ["atime", "mtime", "ctime", "crtime"].iter().any(|t| f.starts_with(t)))
        }),
        n if is_python(n) => inline_code(n, args).iter().any(|code| {
            // With no time, or none for one, the file is given the time it is.
            given_to(code, &["os.utime("]).any(|g| {
                let (given, mut depth) = (own(g), 0_i32);
                let second = given.bytes().position(|b| {
                    depth += i32::from(matches!(b, b'(' | b'[')) - i32::from(matches!(b, b')' | b']'));
                    b == b',' && depth == 0
                });
                second.is_some_and(|at| !given[at..].contains("None"))
            })
        }),
        _ => false,
    }
}

/// Whether the machine's clock is given a time. `date` takes one as digits, in
/// a form macOS's is told by `-f`, or by GNU's `-s`.
fn sets_the_clock(name: &str, args: &[String]) -> bool {
    match name {
        "date" => {
            // A value may look like options: `-d "-5 minutes"`.
            let takes_next = |a: &str| short_value(a, "dfrvzD").is_some_and(|(_, v)| v.is_empty()) || (["--da", "--f", "--ref"].iter().any(|l| a.starts_with(l)) && !a.contains('='));
            let mut next = false;
            let of_its_own = |a: &&String| {
                let value = next;
                next = !value && takes_next(a);
                !value
            };
            let own: Vec<&String> = args.iter().take_while(|a| *a != "--").filter(of_its_own).collect();
            // What follows one of these letters in an argument is its value.
            let flag = |letter: char| own.iter().any(|a| a.split(['d', 'f', 'r', 'v', 'z', 'D', 'I']).next().is_some_and(|a| short(a, letter)));
            let digits = |t: &str| {
                let (time, second) = t.split_once('.').unwrap_or((t, "00"));
                matches!(time.len(), 2 | 4 | 6 | 8 | 10 | 12) && second.len() == 2 && [time, second].iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
            };
            let form = options(args, "dfrvzD").iter().any(|(l, _)| *l == 'f');
            let given = operands(args, "dfrvzD", &["--date", "--file", "--reference"]);
            !flag('j') && (flag('s') || own.iter().any(|a| a.starts_with("--s")) || given.iter().any(|t| digits(t) || (form && !t.starts_with('+'))))
        }
        "timedatectl" => operands(args, "HM", &["--host", "--machine"]).first() == Some(&"set-time"),
        "systemsetup" => args.iter().any(|a| ["-setdate", "-settime"].iter().any(|s| a.eq_ignore_ascii_case(s))),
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
    let roots = |n: &str| matches!(n.trim_start_matches('+'), "" | "root" | "0" | "wheel");
    if root && name == "install" {
        let long = args.iter().filter_map(|a| a.strip_prefix("--owner=").or_else(|| a.strip_prefix("--group=")));
        return options(args, "BfghlMmot").iter().filter(|(l, _)| matches!(l, 'o' | 'g')).map(|(_, v)| *v).chain(long).any(|v| !roots(v));
    }
    if !root || !matches!(name, "chown" | "chgrp") {
        return false;
    }
    if args.iter().any(|a| a.starts_with("--reference")) {
        return true;
    }
    let given = operands(args, "", &["--from"]).first().copied().unwrap_or_default();
    let (owner, group) = if name == "chgrp" { ("", given) } else { given.split_once(':').unwrap_or((given, "")) };
    !roots(owner) || !roots(group)
}

/// Whether a program of this name has arguments worth reading here.
pub(super) fn by_arguments(name: &str) -> bool {
    matches!(plain(name), "chmod" | "chown" | "chgrp" | "touch" | "install" | "setcap" | "chflags" | "chattr" | "setfacl" | "SetFile" | "debugfs" | "date" | "timedatectl")
}

/// Each kind here that a command is.
pub(super) fn kinds(name: &str, args: &[String]) -> impl Iterator<Item = Class> {
    let name = plain(name);
    let others = [
        (Class::SetIdGiven, a_capability(name, args)),
        (Class::AccessListChanged, changes_an_access_list(name, args)),
        (Class::LockChanged, changes_a_lock(name, args)),
        (Class::TimeSet, sets_a_time(name, args)),
        (Class::ClockSet, sets_the_clock(name, args)),
        (Class::HiddenMark, hides(name, args)),
    ];
    by_mode(name, args).classes().chain(others.into_iter().filter_map(|(class, is)| is.then_some(class)))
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
                &["chmod", "ug+sx", "x"],
                &["chmod", "a+rx,u+s", "x"],
                &["chmod", "u=rwxs,go=rx", "x"],
                &["chmod", "4755", "x"],
                &["chmod", "04755", "x"],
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
                &["install", "-m", "755", "-m", "4755", "a", "b"],
                &["install", "--mode=755", "--mod=4755", "a", "b"],
                &["setcap", "cap_setuid+ep", "x"],
                &["setcap", "cap_net_raw,cap_net_admin=eip", "x"],
                &["setcap", "-q", "-n", "0", "=ep", "x"],
                &["setcap", "-", "x"],
                &["setfattr", "-n", "security.capability", "-v", "0x01", "x"],
                &["setfattr", "--name=security.capability", "--value=0x01", "x"],
            ],
            &[
                &["chmod", "+x", "x"],
                &["chmod", "755", "x"],
                &["chmod", "00755", "x"],
                &["chmod", "u-s", "x"],
                &["chmod", "-s", "x"],
                &["chmod", "u+s,u-s", "x"],
                &["chmod", "u+s,u=rwx", "x"],
                &["chmod", "o+s", "x"],
                &["chmod", "-4000", "x"],
                &["chmod", "755", "4755"],
                &["chmod", "--reference=a", "4755"],
                &["chmod", "--ref", "a", "4755"],
                &["chmod"],
                &["install", "-m", "4755", "-m", "755", "a", "b"],
                &["install", "-d", "-m", "2775", "x"],
                &["install", "-m", "755", "4755", "b"],
                &["install", "-g", "4755", "a", "b"],
                &["setcap", "-r", "x"],
                &["setcap", "-v", "cap_setuid+ep", "x"],
                &["setcap", "cap_setuid-ep", "x"],
                &["setfattr", "-x", "security.capability", "x"],
                &["setfattr", "-n", "user.note", "-v", "1", "x"],
                &["getcap", "-r", "/"],
            ],
        );
        each_is(
            Class::SetGroupGiven,
            &[&["chmod", "g+s", "x"], &["chmod", "2755", "x"], &["chmod", "-R", "g+s", "x"], &["chmod", "u+s,u=rwx,g+s", "x"], &["install", "-m", "2755", "a", "b"]],
            &[&["chmod", "g-s", "x"], &["chmod", "g+s,g=rx", "x"]],
        );
    }

    /// T1548.001: a set-group-ID bit on a folder gives nobody rights, and a
    /// mode copied from another file is that file's.
    #[test]
    fn a_mode_is_told_by_the_files_a_command_names() {
        let mode = |path: &str| match path {
            "/w/folder" | "/w/other" => Some(0o040_755),
            "/w/root" => Some(0o104_755),
            "/w/shared" => Some(0o102_755),
            "/w/open" => Some(0o100_666),
            "/w/plain" => Some(0o100_644),
            "/w/link" => Some(0o120_777),
            _ => None,
        };
        let args = |line: &[&str]| -> Vec<String> { line.iter().map(|a| (*a).to_owned()).collect() };
        for (line, want) in [
            (&["chmod", "g+s", "folder"][..], true),
            (&["chmod", "-v", "--", "2775", "/w/folder", "./other"], true),
            (&["chmod", "g+s", "plain"], false),
            (&["chmod", "g+s", "folder", "plain"], false),
            (&["chmod", "g+s", "gone"], false),
            (&["chmod", "-R", "g+s", "folder"], false),
            (&["chmod", "g+s"], false),
            (&["chmod", "755", "folder"], false),
        ] {
            assert_eq!(groups_only_folders(&Ran { path: "/usr/bin/chmod", args: &args(line), script: None, history_off: false }, Some("/w"), mode), want, "{line:?}");
        }
        for (line, want) in [
            (&["chmod", "--reference=root", "x"][..], Some(Class::SetIdGiven)),
            (&["chmod", "-v", "--ref", "/w/root", "x"], Some(Class::SetIdGiven)),
            (&["chmod", "--reference", "shared", "x"], Some(Class::SetGroupGiven)),
            (&["chmod", "--reference=open", "x"], Some(Class::OpenToAll)),
            (&["chmod", "--reference=plain", "x"], None),
            (&["chmod", "--reference=gone", "x"], None),
            (&["chmod", "--reference=link", "x"], None),
            (&["chmod", "755", "root"], None),
        ] {
            assert_eq!(copies_a_mode(&Ran { path: "/usr/bin/chmod", args: &args(line), script: None, history_off: false }, Some("/w"), mode), Vec::from_iter(want), "{line:?}");
        }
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
                &["chmod", "o+wt,-t", "x"],
                &["chmod", "o+w", "x"],
                &["chmod", "a+w", "x"],
                &["chmod", "ugo+rwx", "x"],
                &["chmod", "a=rw", "x"],
                &["chmod", "u+x,o+w", "x"],
                &["chmod", "go=u", "x"],
                &["chmod", "-f", "--", "o+w", "x"],
                &["install", "-m", "0666", "a", "b"],
                &["install", "-dm777", "x"],
                &["chmod", "u+t,o+w", "x"],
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
                &["chmod", "1777", "x"],
                &["chmod", "a+rwxt", "x"],
                &["chmod", "a+rwx,+t", "x"],
                &["install", "-d", "-m", "1777", "x"],
                &["install", "-c", "-m", "644", "a", "b"],
                &["install", "-m755", "a", "b"],
                &["install", "a", "b"],
                &["install", "-d", "x"],
            ],
        );
    }

    /// T1222.002: an access list, and the marks that keep a file as it is, each
    /// told by itself.
    #[test]
    fn a_change_of_an_access_list_or_a_lock_is_told() {
        each_is(
            Class::AccessListChanged,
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
                &["setfacl", "-m", "u:guest:rw", "x"],
                &["setfacl", "-Rm", "u:guest:rw", "x"],
                &["setfacl", "-b", "x"],
                &["setfacl", "-d", "-x", "u:guest", "x"],
                &["setfacl", "--modify=u:guest:rw", "x"],
                &["setfacl", "--restore", "acls"],
                &["setfacl", "--resto=acls"],
            ],
            &[
                &["chmod", "-C", "x"],
                &["chmod", "-v", "644", "x"],
                &["chmod", "644", "-N"],
                &["setfacl", "--test", "-m", "u:guest:rw", "x"],
                &["setfacl", "--help"],
                &["getfacl", "-R", "x"],
                &["ls", "-le", "x"],
            ],
        );
        each_is(
            Class::LockChanged,
            &[
                &["chflags", "uchg", "x"],
                &["chflags", "-R", "nouchg", "x"],
                &["chflags", "-h", "nodump,schg", "x"],
                &["chflags", "-R", "0", "x"],
                &["SetFile", "-a", "L", "x"],
                &["chattr", "+i", "x"],
                &["chattr", "-i", "x"],
                &["chattr", "-R", "-ia", "x"],
                &["chattr", "+Ca", "x"],
                &["chattr", "=", "x"],
            ],
            &[
                &["chflags", "nohidden", "x"],
                &["chflags", "nodump", "x"],
                &["SetFile", "-a", "C", "L"],
                &["chattr", "+C", "x"],
                &["chattr", "-R", "-V", "+C", "x"],
                &["lsattr", "-a", "x"],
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
            ("/usr/bin/install", &["install", "-o", "nobody", "-m", "644", "a", "b"]),
            ("/usr/bin/install", &["install", "--owner=nobody", "a", "b"]),
        ] {
            assert!(given(path, line, true) && !given(path, line, false), "{line:?}");
        }
        for (path, line) in [
            ("/usr/bin/chown", &["chown", "root:root", "x"][..]),
            ("/usr/sbin/chown", &["chown", "-R", "0:wheel", "x"]),
            ("/usr/bin/chown", &["chown", "+0:+0", "x"]),
            ("/usr/bin/install", &["install", "-o", "root", "-g", "wheel", "a", "b"]),
            ("/usr/bin/install", &["install", "--owner=root", "--group=0", "a", "b"]),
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
                &["python3", "-c", "import os; os.utime('x', (0, 0))"],
                &["python3", "-c", "import os; os.utime(os.path.join('a', 'b'), ns=(0, 0))"],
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
                &["touch", "-d", "now", "x"],
                &["touch", "--date=now", "x"],
                &["touch", "-d", "today", "x"],
                &["SetFile", "-a", "C", "x"],
                &["SetFile", "-t", "APPL", "-c", "dm", "x"],
                &["debugfs", "-R", "stat /x", "/dev/x"],
                &["debugfs", "-R", "dump /x mtime", "/dev/x"],
                &["python3", "-c", "import os; os.utime('x')"],
                &["python3", "-c", "import os; os.utime(os.path.join('a', 'b'), None)"],
                &["debugfs", "-w", "-R", "set_inode_field /x mode 0100644", "/dev/x"],
                &["GetFileInfo", "-d", "x"],
            ],
        );
    }

    /// T1070.006: the clock set back, by which a plain `touch` then gives a
    /// false time, and the same program asked only to show or work one out.
    #[test]
    fn a_clock_set_is_told() {
        each_is(
            Class::ClockSet,
            &[
                &["date", "010100001971"],
                &["date", "-u", "0101000071.00"],
                &["date", "-s", "1971-01-01"],
                &["date", "-d", "-1 jiffy", "-s", "@0"],
                &["date", "-us@0"],
                &["date", "--set=1971-01-01"],
                &["date", "--set", "@0"],
                &["date", "-f", "%Y", "1971"],
                &["gdate", "-s", "@0"],
                &["busybox", "date", "-s", "@0"],
                &["timedatectl", "set-time", "1971-01-01"],
                &["timedatectl", "--no-ask-password", "set-time", "1971-01-01"],
                &["systemsetup", "-setdate", "01:01:71"],
            ],
            &[
                &["date"],
                &["date", "+%s"],
                &["date", "-u", "+%Y%m%d"],
                &["date", "-Iseconds"],
                &["date", "-uIseconds"],
                &["date", "-d", "20240101", "+%s"],
                &["date", "-d", "-5 minutes", "+%s"],
                &["date", "-d", "-10 seconds"],
                &["date", "-ud", "-2 weeks"],
                &["date", "--date", "-5 minutes"],
                &["date", "--da", "-5 minutes", "+%s"],
                &["date", "--date", "20240101"],
                &["date", "--date=yesterday", "+%s"],
                &["date", "-r", "1700000000", "+%F"],
                &["date", "-v-1d", "+%F"],
                &["date", "-v", "-1d"],
                &["date", "-j", "-f", "%Y-%m-%d", "2024-01-01", "+%s"],
                &["date", "-jf", "%Y", "2024", "+%s"],
                &["date", "-f", "dates.txt", "+%s"],
                &["date", "--help"],
                &["timedatectl"],
                &["timedatectl", "set-timezone", "UTC"],
                &["timedatectl", "set-ntp", "true"],
                &["systemsetup", "-gettimezone"],
                &["systemsetup", "-settimezone", "GMT"],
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
        let is = |user, group, open| Gives { user, group, open, sticky: false };
        for (mode, want) in [
            ("6777", is(true, true, true)),
            ("u=s,g=rx", is(true, false, false)),
            ("u+s,a=rx", is(false, false, false)),
            ("+s,g-s", is(true, false, false)),
            ("o+w=r", is(false, false, false)),
            ("o+w,g+x", is(false, false, true)),
            ("+t", Gives { sticky: true, ..Gives::default() }),
            ("o+t,o-t", Gives::default()),
            ("", Gives::default()),
            ("=", Gives::default()),
            ("é+w", Gives::default()),
            ("o+é", Gives::default()),
            ("77777777777777777777", Gives::default()),
        ] {
            assert_eq!(gives(mode), want, "{mode:?}");
        }
    }
}
