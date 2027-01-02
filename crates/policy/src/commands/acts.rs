//! More acts a command line shows, each by the few plain forms it takes.

use super::{Ran, below_temp, compiles_dropped, dropped, is_python, is_shell, last, program, shell_option_valued, shell_text, short, unversioned};
use crate::tools::Class;

/// Whether one of the short options `letter`s, or one of `long`, is given.
fn given(args: &[String], letter: char, long: &[&str]) -> bool {
    args.iter().any(|a| short(a, letter) || long.contains(&a.as_str()))
}

/// Whether a program writes what it unpacks. One file goes by many of these
/// names, so the name it was `started` by counts too.
pub(super) fn unpacks(name: &str, started: &str, args: &[String]) -> bool {
    let always = |n: &str| matches!(n, "gunzip" | "unpigz" | "funzip" | "zcat" | "gzcat" | "bunzip2" | "bzcat" | "unxz" | "xzcat" | "unlzma" | "lzcat" | "unzstd" | "zstdcat" | "lz4cat" | "unlz4");
    match name {
        n if always(n) => true,
        "gzip" | "pigz" | "bzip2" | "pbzip2" | "xz" | "lzma" | "zstd" | "lz4" | "brotli" => always(started) || given(args, 'd', &["--decompress", "--uncompress"]),
        "unzip" => args.iter().any(|a| short(a, 'p') || short(a, 'c')),
        "7z" | "7za" | "7zr" | "7zz" => args.iter().any(|a| a == "-so"),
        "tar" | "gtar" | "bsdtar" => args.iter().any(|a| short(a, 'O') || a == "--to-stdout") || args.first().is_some_and(|a| !a.starts_with('-') && a.contains('x') && a.contains('O')),
        _ => false,
    }
}

/// Whether a program writes what it decrypts.
pub(super) fn decrypts(name: &str, args: &[String]) -> bool {
    const CIPHERS: [&str; 13] = ["aes", "aria", "blowfish", "bf", "camellia", "cast", "chacha", "des", "idea", "rc2", "rc4", "seed", "sm4"];
    let cipher = |a: &str| CIPHERS.iter().any(|c| a.starts_with(c));
    match name {
        "openssl" => args.iter().any(|a| a == "-d") && (args.first().is_some_and(|a| cipher(a)) || args.iter().any(|a| a.strip_prefix('-').is_some_and(cipher))),
        "gpg" | "gpg2" | "age" | "rage" => given(args, 'd', &["--decrypt"]),
        _ => false,
    }
}

/// Whether a program writes a file's later part alone, as a script does that
/// carries a program after its own last line.
pub(super) fn carves(name: &str, args: &[String]) -> bool {
    match name {
        "tail" | "gtail" => {
            let from = |a: &str| a.strip_prefix('+').is_some_and(|n| n.bytes().next().is_some_and(|b| b.is_ascii_digit()) && !matches!(n, "0" | "1"));
            args.iter().any(|a| from(a.trim_start_matches("--lines=").trim_start_matches("--bytes=").trim_start_matches("-n").trim_start_matches("-c")))
        }
        "dd" | "gdd" => args.iter().any(|a| ["skip=", "iseek="].iter().any(|s| a.strip_prefix(s).is_some_and(|n| n != "0"))),
        "sed" | "gsed" => args.iter().any(|a| (a.starts_with("1,") && a.ends_with('d')) || (a.ends_with(",$p") && a != "1,$p")),
        _ => false,
    }
}

/// As far as is looked from any one mark in a text, so that a text of nothing
/// but marks is read no more than this many times over.
const NEAR: usize = 256;

/// The most places in one text looked at for a key taken from the machine, or
/// for a command whose output is run.
pub(super) const PLACES: usize = 1024;

/// The first [`NEAR`] bytes of a text, or a little less.
pub(super) fn start_of(text: &str) -> &str {
    let mut to = text.len().min(NEAR);
    while !text.is_char_boundary(to) {
        to -= 1;
    }
    &text[..to]
}

/// The last [`NEAR`] bytes of a text, or a little less.
pub(super) fn finish_of(text: &str) -> &str {
    let mut from = text.len().saturating_sub(NEAR);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    &text[from..]
}

/// The commands of a shell's text, by the marks between them. A pipe and what a
/// command is given by another stay in it.
pub(super) fn commands(text: &str) -> impl Iterator<Item = &str> {
    text.split([';', '&', '\n'])
}

/// Whether a file is made to be large and empty: a disk's image, or swap.
fn is_image(path: &str) -> bool {
    let path = path.trim_matches(['"', '\'']);
    [".img", ".raw", ".qcow2", ".iso", ".vmdk", ".vdi", ".vhd", ".vhdx", ".ext4", ".swap", ".dmg"].iter().any(|e| path.ends_with(e)) || last(path).starts_with("swap")
}

const FILL: [&str; 3] = ["/dev/zero", "/dev/urandom", "/dev/random"];

/// Whether one command of a shell's text puts such bytes, and nothing made of
/// them, on a file's end: only programs that pass bytes on stand in it.
fn appends_filling(command: &str) -> bool {
    let passes_on = |stage: &str| stage.split_whitespace().next().is_some_and(|w| matches!(last(w), "head" | "tail" | "cat" | "dd"));
    let onto = command.match_indices(">>").find(|(at, _)| !command[..*at].ends_with('2')).map(|(at, _)| &command[at + 2..]);
    onto.is_some_and(|to| !to.split_whitespace().next().is_none_or(is_image))
        && FILL.iter().any(|f| command.contains(f))
        && !command.contains("$(")
        && !command.contains('`')
        && command.split('|').all(passes_on)
}

/// Whether empty or random bytes are put on the end of a file that is there.
fn pads(name: &str, args: &[String], text: Option<&str>) -> bool {
    let to_image = || args.iter().any(|a| is_image(a));
    let value = |key: &str| args.iter().find_map(|a| a.strip_prefix(key));
    match name {
        "truncate" | "gtruncate" => {
            let grows = args.iter().enumerate().any(|(i, a)| match a.strip_prefix("--size").map(|v| v.trim_start_matches('=')).or_else(|| a.strip_prefix('-').and_then(|o| o.trim_start_matches(['c', 'o']).strip_prefix('s'))) {
                Some("") => args.get(i + 1).is_some_and(|v| v.starts_with('+')),
                Some(v) => v.starts_with('+'),
                None => false,
            });
            grows && !to_image()
        }
        "dd" | "gdd" => {
            let appends = value("oflag=").is_some_and(|f| f.contains("append")) || (value("conv=").is_some_and(|c| c.contains("notrunc")) && value("seek=").is_some());
            value("if=").is_some_and(|f| FILL.contains(&f)) && appends && !to_image()
        }
        _ => text.is_some_and(|t| t.contains(">>") && FILL.iter().any(|f| t.contains(f)) && commands(t).any(appends_filling)),
    }
}

/// Whether a fetch says it is a person's web browser.
fn poses_as_a_browser(name: &str, args: &[String]) -> bool {
    let option = match name {
        "curl" => 'A',
        "wget" | "wget2" => 'U',
        _ => return false,
    };
    let browser = |v: &str| v.trim_start().starts_with("Mozilla/");
    let named = |a: &str| a.to_ascii_lowercase().find("user-agent:").is_some_and(|at| browser(&a[at + "user-agent:".len()..]));
    args.iter().enumerate().any(|(i, a)| {
        let before = i.checked_sub(1).map_or("", |b| args[b].as_str());
        let own = a.strip_prefix("--user-agent=").or_else(|| a.strip_prefix('-')?.strip_prefix(option));
        let header = a.starts_with("-H") || a.starts_with("--header=") || before == "--header" || (!before.starts_with("--") && before.starts_with('-') && before.ends_with('H'));
        own.is_some_and(browser) || (browser(a) && (before == "--user-agent" || (!before.starts_with("--") && before.starts_with('-') && before.ends_with(option)))) || (header && named(a))
    })
}

/// Whether a database is told to run a program or load code of the machine's
/// own, which a stored procedure is made to do.
fn has_a_database_run_code(name: &str, args: &[String]) -> bool {
    if !matches!(name, "psql" | "mysql" | "mariadb" | "sqlcmd" | "tsql") {
        return false;
    }
    args.iter().any(|a| {
        let text = a.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        let makes = text.contains("create ") && (text.contains("function ") || text.contains("procedure "));
        let copies = || text.split("copy ").skip(1).any(|t| [" from program", " to program"].iter().any(|w| t.split(w).skip(1).any(|r| start_of(r).trim_start().starts_with(['\'', '$']) || start_of(r).trim_start().starts_with("e'"))));
        ["xp_cmdshell", "sp_oacreate", "create assembly"].iter().any(|w| text.contains(w))
            || (name == "psql" && copies())
            || (text.contains("install plugin ") && text.contains(" soname "))
            || (makes && [" soname ", "language c", "language 'c'", "plpython", "plperlu", "plsh"].iter().any(|w| text.contains(w)))
    })
}

/// Whether a shell's text compares, where it reads how long the machine has
/// been up: a test, not a sum or a line shown.
fn checks_the_uptime(text: &str) -> bool {
    let within = |open: &str, close: &str| text.split(open).skip(1).any(|t| t.split(close).next().is_some_and(|t| t.contains(" < ") || t.contains(" > ")));
    ["/proc/uptime", "kern.boottime", "uptime -s"].iter().any(|u| text.contains(u)) && ([" -lt ", " -gt ", " -le ", " -ge "].iter().any(|c| text.contains(c)) || within("((", "))") || within("[[", "]]"))
}

/// Whether what a shell puts in a word is of this machine alone.
fn of_the_machine(inner: &str) -> bool {
    ["machine-id", "/sys/class/net", "/sys/class/dmi"].iter().any(|p| inner.contains(p))
        || inner.split(|c: char| c.is_whitespace() || c == '|').any(|w| matches!(last(w), "hostname" | "uname" | "whoami" | "hostid" | "dmidecode" | "ioreg" | "ifconfig"))
}

/// Whether the word a shell's text ends in is a key's: the option before it, or
/// its own start, says so.
fn in_a_keys_place(before: &str) -> bool {
    let before = finish_of(before);
    let at = before.rfind(char::is_whitespace).map_or(0, |i| i + 1);
    let word = &before[at..];
    matches!(before[..at].split_whitespace().next_back(), Some("-k" | "-K" | "-pass" | "--passphrase")) || ["-k", "-K", "--passphrase="].iter().any(|o| word.starts_with(o))
}

/// Whether a shell's text decrypts with a key it takes from this machine.
fn keyed_to_the_machine(text: &str) -> bool {
    // Most text names neither, and is not read word by word.
    let named = |c: &str| c.contains("openssl") || c.contains("gpg");
    named(text) && commands(text).filter(|c| named(c)).any(|c| {
        let words = || c.split(|c: char| c.is_whitespace() || "|()`\"'".contains(c));
        let decrypts = (words().any(|w| last(w) == "openssl") && words().any(|w| w == "-d")) || (words().any(|w| matches!(last(w), "gpg" | "gpg2")) && words().any(|w| matches!(w, "-d" | "--decrypt")));
        if !decrypts {
            return false;
        }
        let bracketed = c.match_indices("$(").take(PLACES).map(|(at, _)| (at, start_of(&c[at + 2..]), ')'));
        let ticked = c.match_indices('`').step_by(2).take(PLACES).map(|(at, _)| (at, start_of(&c[at + 1..]), '`'));
        bracketed.chain(ticked).any(|(at, rest, close)| of_the_machine(&rest[..rest.find(close).unwrap_or(rest.len())]) && in_a_keys_place(&c[..at]))
            || ["$HOSTNAME", "${HOSTNAME"].iter().any(|v| c.match_indices(v).take(PLACES).any(|(at, _)| in_a_keys_place(&c[..at])))
    })
}

/// Whether what names a program's parts is taken out of one dropped in a shared
/// temporary folder, or never put in it. macOS keeps `strip` and many other
/// tools in one file, whose name may be any of theirs, so it must have been
/// `started` as `strip` too.
fn strips_dropped(name: &str, started: &str, args: &[String]) -> bool {
    let strip = |n: &str| unversioned(n).rsplit('-').next().is_some_and(|n| matches!(n, "strip" | "sstrip"));
    (strip(name) && strip(started) && args.iter().any(|a| !a.starts_with('-') && dropped(a))) || (compiles_dropped(name, args) && args.iter().any(|a| matches!(a.as_str(), "-s" | "-Wl,-s" | "-Wl,--strip-all")))
}

/// The code an interpreter is given on its command line: what follows the
/// option for it, up to the script. An option that takes a word takes the rest
/// of its own argument, or the next one.
fn inline<'a>(name: &str, args: &'a [String]) -> Vec<&'a str> {
    let (code, valued) = match unversioned(name) {
        _ if is_python(name) => ("c", "mWXQ"),
        "perl" => ("eE", "ImMxiFDVl0C"),
        "ruby" => ("e", "IrCExiFKTW"),
        "node" | "nodejs" => ("ep", "rC"),
        _ => return Vec::new(),
    };
    let mut found = Vec::new();
    let mut rest = args.iter().map(String::as_str);
    while let Some(a) = rest.next() {
        if matches!(a, "--eval" | "--print") {
            found.extend(rest.next());
            continue;
        }
        if a.starts_with("--") && a.len() > 2 {
            continue;
        }
        let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty() && *l != "-") else { break };
        let Some((at, letter)) = letters.char_indices().find(|(_, l)| code.contains(*l) || valued.contains(*l)) else { continue };
        let own = &letters[at + letter.len_utf8()..];
        if code.contains(letter) {
            found.extend(if own.is_empty() { rest.next() } else { Some(own) });
        } else if own.is_empty() && matches!(letter, 'I' | 'r' | 'W' | 'X' | 'Q') {
            rest.next();
        }
        // Python's code and its module are the last of its options.
        if is_python(name) && matches!(letter, 'c' | 'm') {
            break;
        }
    }
    found
}

/// What each of `calls` in `code` is given first, its name and quotes off.
pub(super) fn given_to<'a>(code: &'a str, calls: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
    calls.iter().flat_map(move |call| {
        code.match_indices(call).map(move |(at, _)| {
            let quotes = ['(', ' ', '"', '\''];
            let first = start_of(&code[at + call.len()..]).trim_start_matches(quotes);
            first.strip_prefix("name=").unwrap_or(first).trim_start_matches(quotes)
        })
    })
}

/// Whether that code loads a library from a shared temporary folder.
fn loads_dropped(name: &str, args: &[String]) -> bool {
    inline(name, args).iter().any(|a| given_to(a, &["CDLL(", "PyDLL(", "LoadLibrary(", "dlopen(", "dlopen ", "dl_load_file("]).any(|first| below_temp(first).is_some()))
}

/// Whether that code calls the system itself, past the language's own library.
/// Asking which C library is there is not such a call.
fn calls_the_system(name: &str, args: &[String]) -> bool {
    let system = |first: &str| ["None", "libc.", "libc'", "libc\"", "libSystem", "ctypes.util.find_library(", "find_library("].iter().any(|l| first.starts_with(l));
    let asks = |first: &str| first.split_once(')').is_some_and(|(_, then)| then.trim_start_matches(')').starts_with(".gnu_get_libc_version"));
    inline(name, args).iter().any(|a| given_to(a, &["CDLL(", "PyDLL(", "LoadLibrary("]).any(|first| system(first) && !asks(first)) || (matches!(unversioned(name), "perl" | "ruby") && a.contains("syscall")))
}

/// Whether a window is taken from the screen while its program goes on.
fn hides_a_window(name: &str, args: &[String]) -> bool {
    match name {
        "xdotool" => args.iter().any(|a| a == "windowunmap"),
        "wmctrl" => args.iter().any(|a| a.starts_with("add,") && (a.contains("hidden") || a.contains("skip_taskbar"))),
        // macOS's, which starts an application hidden.
        "open" => args.iter().take_while(|a| *a != "--args").any(|a| short(a, 'j') || a == "--hide"),
        _ => false,
    }
}

/// Whether a file dropped in a shared temporary folder is put among the
/// system's own programs.
fn moves_in(name: &str, args: &[String]) -> bool {
    const SYSTEM: [&str; 9] = ["/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin", "/etc/init.d"];
    puts_a_file(name) && SYSTEM.iter().any(|s| below(destination(args), s).is_some()) && args.iter().any(|a| dropped(a))
}

/// What of a path follows a folder: nothing for the folder itself.
fn below<'a>(path: &'a str, folder: &str) -> Option<&'a str> {
    path.strip_prefix(folder).filter(|r| r.is_empty() || r.starts_with('/'))
}

fn puts_a_file(name: &str) -> bool {
    matches!(name, "mv" | "cp" | "install" | "gmv" | "gcp" | "ginstall")
}

/// Where `mv`, `cp` or `install` puts what it is given.
fn destination(args: &[String]) -> &str {
    let target = args.iter().enumerate().find_map(|(i, a)| match a.as_str() {
        "--target-directory" => args.get(i + 1).map(String::as_str),
        a if a.starts_with("--") => a.strip_prefix("--target-directory="),
        a => match a.strip_prefix('-')?.split_once('t')?.1 {
            "" => args.get(i + 1).map(String::as_str),
            own => Some(own),
        },
    });
    target.or_else(|| args.last().map(String::as_str)).unwrap_or_default()
}

/// The first of `letters` in the short options `arg` that takes a value, and
/// that value where it is in the same argument.
pub(super) fn short_value<'a>(arg: &'a str, letters: &str) -> Option<(char, &'a str)> {
    let given = arg.strip_prefix('-').filter(|o| !o.starts_with('-'))?;
    let (at, letter) = given.char_indices().find(|(_, l)| letters.contains(*l))?;
    Some((letter, &given[at + letter.len_utf8()..]))
}

/// What `args` holds beside options: each of `long`, and of the short options
/// `letters`, takes a value, the next argument where it is not in its own.
pub(super) fn operands<'a>(args: &'a [String], letters: &str, long: &[&str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            found.extend(it.by_ref().map(String::as_str));
        } else if a.len() < 2 || !a.starts_with('-') {
            found.push(a.as_str());
        } else if long.contains(&a.as_str()) || short_value(a, letters).is_some_and(|(_, v)| v.is_empty()) {
            it.next();
        }
    }
    found
}

/// Whether a program changes files where they are. A letter after one that takes
/// a value is the value's: `-MList::Util` and `-Ilib` hold no `-i`.
pub(super) fn edits_in_place(name: &str, args: &[String]) -> bool {
    let (valued, next, permutes) = match unversioned(name) {
        "sed" | "gsed" => ("ef", "ef", true),
        "perl" => ("eEMmIFxCDdV", "eEI", false),
        "ruby" => ("erICFEKTWx", "erICE", false),
        _ => return false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            return false;
        }
        if a.starts_with("--in-place") && permutes {
            return true;
        }
        let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty() && !l.starts_with('-')) else {
            if matches!(a.as_str(), "--encoding" | "--external-encoding" | "--internal-encoding") {
                it.next();
            }
            if permutes || a.starts_with("--") {
                continue;
            }
            return false;
        };
        match letters.char_indices().find(|(_, l)| *l == 'i' || (permutes && *l == 'I') || valued.contains(*l)) {
            Some((_, 'i')) => return true,
            Some((_, 'I')) if permutes => return true,
            Some((at, l)) if at + 1 == letters.len() && next.contains(l) => {
                it.next();
            }
            _ => {}
        }
    }
    false
}

/// Whether the parts a dropped program is known by are taken out of it or
/// named anew, a packer's mark among them.
fn alters_a_tool(name: &str, args: &[String]) -> bool {
    const VALUED: [&str; 38] = [
        "--remove-section", "--rename-section", "--update-section", "--redefine-sym", "--redefine-syms", "--add-section", "--dump-section", "--only-section", "--keep-section", "--set-section-flags", "--set-section-alignment",
        "--strip-symbol", "--strip-symbols", "--strip-unneeded-symbol", "--keep-symbol", "--keep-symbols", "--globalize-symbol", "--localize-symbol", "--weaken-symbol", "--keep-global-symbol", "--add-symbol", "--prefix-symbols",
        "--prefix-sections", "--input-target", "--output-target", "--target", "--binary-architecture", "--change-section-address", "--change-section-vma", "--change-section-lma", "--adjust-section-vma", "--change-addresses",
        "--change-start", "--set-start", "--gap-fill", "--pad-to", "--add-gnu-debuglink", "--byte",
    ];
    if unversioned(name).rsplit('-').next() == Some("objcopy") {
        let part = |a: &String| a.starts_with("-R") || ["--remove-section", "--rename-section", "--update-section", "--redefine-sym"].iter().any(|o| a.starts_with(o));
        return args.iter().any(part) && operands(args, "RjOIBFNKLGWbi", &VALUED).first().is_some_and(|input| dropped(input));
    }
    args.iter().any(|a| dropped(a)) && args.iter().any(|a| a.contains("UPX!")) && edits_in_place(name, args)
}

/// Whether a program edits, where it is, the script `starter` runs, where that is
/// a shell: what a shell puts for `$0` is the very word it was given.
pub fn rewrites_its_starter(r: &Ran<'_>, starter: &[String]) -> bool {
    let Some((mut shell, mut given)) = starter.split_first() else { return false };
    if last(shell) == "busybox" {
        let Some((applet, rest)) = given.split_first() else { return false };
        (shell, given) = (applet, rest);
    }
    is_shell(last(shell).trim_start_matches('-')) && script_word(given).is_some_and(|word| rewrites(r, word))
}

/// The word a shell was given for the script it runs, where it was given one.
/// Unverified on macOS: whether a script that is started by itself has the
/// shell first among its arguments, as the shell is given them, or its own word
/// first, as it was started. Either is read.
pub fn script_of_a_shell<'a>(r: &Ran<'a>) -> Option<&'a str> {
    let (name, args) = program(r);
    let first = r.args.first().filter(|_| is_shell(name))?;
    if r.script.is_some() && !is_shell(last(first).trim_start_matches('-')) {
        return (!first.is_empty()).then_some(first);
    }
    script_word(args)
}

/// Whether a program edits, where it is, the file `word` names.
pub fn rewrites(r: &Ran<'_>, word: &str) -> bool {
    let (name, args) = program(r);
    edits_in_place(name, args) && args.iter().skip(1).any(|a| a == word)
}

/// The script among the arguments of a shell, its own name left out.
fn script_word(given: &[String]) -> Option<&str> {
    let mut it = given.iter();
    while let Some(a) = it.next() {
        if a.len() < 2 || !a.starts_with(['-', '+']) {
            return (!a.is_empty()).then_some(a.as_str());
        }
        if short(a, 'c') {
            return None;
        }
        if shell_option_valued(a) {
            it.next();
        }
    }
    None
}

/// Whether a command looks for a debugger on macOS, or keeps one off, as
/// malware does there: code on a command line that has the kernel let no
/// debugger near, or that reads whether one is there, and a shell's text that
/// looks for the mark `ps` puts beside a program that has one.
pub fn looks_for_a_debugger(r: &Ran<'_>) -> bool {
    let (name, args) = program(r);
    if is_shell(name) {
        return shell_text(args).is_some_and(super::asked_ps::asks_ps_of_itself);
    }
    inline(name, args).iter().any(|code| keeps_a_debugger_off(code) || reads_the_traced_mark(code))
}

/// `PT_DENY_ATTACH`, as macOS's `ptrace.h` numbers it, asked by the call's name
/// or by its number.
fn keeps_a_debugger_off(code: &str) -> bool {
    let word = |w: &str| w.rsplit('(').next().unwrap_or_default().trim().to_ascii_lowercase();
    let denies = |w: &str| matches!(&*word(w), "31" | "0x1f") || w.trim().ends_with("PT_DENY_ATTACH");
    let words = |given: &'static [&'static str]| given_to(code, given).take(PLACES).map(|g| g.split([',', ')']));
    words(&["ptrace("]).any(|mut w| w.next().is_some_and(denies))
        || words(&["syscall(", "syscall "]).any(|mut w| w.next().is_some_and(|n| matches!(&*word(n), "26" | "0x1a")) && w.next().is_some_and(denies))
}

/// The kernel's own mark on a process that a debugger holds, asked of the
/// system by one of the calls that give it: by name, or as the bit it is, taken
/// from what `sysctl` says of a process.
fn reads_the_traced_mark(code: &str) -> bool {
    let holds = |any: &[&str]| any.iter().any(|w| code.contains(w));
    if holds(&["P_TRACED", "CS_DEBUGGED"]) && holds(&["sysctl", "csops", "proc_pidinfo"]) {
        return true;
    }
    if !(code.contains("sysctl(") && code.contains("0x800")) {
        return false;
    }
    let bare: String = code.split_whitespace().collect();
    (bare.contains("KERN_PROC") || bare.contains("1,14,1,")) && (bare.contains("&0x800") || bare.contains("0x800&"))
}

/// Whether a lock is tried, and not waited for, on a hidden file in a shared
/// temporary folder. What follows the file is the command's own.
fn takes_a_hidden_lock(name: &str, args: &[String]) -> bool {
    if name != "flock" {
        return false;
    }
    let mut tried = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.len() < 2 || !a.starts_with('-') {
            return tried && below_temp(a).is_some_and(|b| last(b).starts_with('.'));
        }
        let waits = match short_value(a, "wE") {
            Some((l, "")) => it.next().filter(|_| l == 'w').map(String::as_str),
            Some((l, v)) => (l == 'w').then_some(v),
            None => match a.split_once('=') {
                Some(("--timeout" | "--wait", v)) => Some(v),
                _ if matches!(a.as_str(), "--timeout" | "--wait") => it.next().map(String::as_str),
                _ => None,
            },
        };
        if a == "--conflict-exit-code" {
            it.next();
        }
        tried |= short(a, 'n') || matches!(a.as_str(), "--nonblock" | "--nb") || waits == Some("0");
    }
    false
}

/// `code` with its comments, and what its quotes and JavaScript's patterns hold,
/// left out.
fn bare(code: &str, python: bool) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    let mut before = '(';
    while let Some(c) = rest.chars().next() {
        let three = python && matches!(c, '"' | '\'') && rest.as_bytes().get(..3).is_some_and(|b| b.iter().all(|x| *x == c as u8));
        let comment = if python { c == '#' } else { rest.starts_with("//") };
        let pattern = !python && c == '/' && matches!(before, '(' | ',' | '=' | ':' | '[' | '!' | '&' | '|' | '?' | '{' | '}' | ';' | '>');
        if comment {
            rest = rest.find('\n').map_or("", |at| &rest[at..]);
        } else if three {
            let end = &rest[..3];
            rest = rest[3..].split_once(end).map_or("", |(_, after)| after);
        } else if pattern || matches!(c, '"' | '\'' | '`') {
            let mut it = rest.char_indices().skip(1);
            let mut end = rest.len();
            while let Some((at, x)) = it.next() {
                if x == '\\' {
                    it.next();
                } else if x == c {
                    end = at + 1;
                    break;
                }
            }
            rest = &rest[end..];
            before = ')';
            out.push(' ');
        } else {
            rest = &rest[c.len_utf8()..];
            if !c.is_whitespace() {
                before = c;
            }
            out.push(c);
        }
    }
    out
}

/// Whether code on a command line reads a file, puts its bytes through an
/// exclusive or, and writes the outcome. The same mark in a pattern does not
/// count, nor between two sets or in a sum, since neither makes bytes.
fn scrambles_a_file(name: &str, args: &[String]) -> bool {
    let python = is_python(name);
    let (reads, writes, bytes): (&[&str], &[&str], &[&str]) = if python {
        (&["read(", "read_bytes("], &["write(", "write_bytes("], &["bytes(", "bytearray(", "chr("])
    } else if matches!(unversioned(name), "node" | "nodejs") {
        (&["readFileSync("], &["writeFileSync("], &["from(", "alloc(", "map(", "fromCharCode("])
    } else {
        return false;
    };
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let value = |c: char| word(c) || matches!(c, ')' | ']');
    let mixes = |t: &str| t.match_indices('^').any(|(at, _)| finish_of(&t[..at]).trim_end().ends_with(value) && start_of(&t[at + 1..]).trim_start_matches([' ', '=', '(']).starts_with(value));
    let holds = |t: &str, any: &[&str]| any.iter().any(|w| t.contains(w));
    // `bytes(` and not `read_bytes(`; and one byte of many changed in its place.
    let makes = |t: &str| bytes.iter().any(|w| t.match_indices(w).any(|(at, _)| !t[..at].ends_with(word))) || t.match_indices("^=").any(|(at, _)| finish_of(&t[..at]).trim_end().ends_with(']'));
    inline(name, args).iter().any(|t| {
        t.contains('^') && holds(t, reads) && holds(t, writes) && holds(t, &["open(", "_bytes(", "FileSync("]) && {
            let code = bare(t, python);
            makes(&code) && mixes(&code)
        }
    })
}

/// Whether one of the system's programs, or a folder of them, is covered by
/// another file, which is then run, and shows what it likes, in its place.
fn covers_a_program(name: &str, args: &[String]) -> bool {
    const PROGRAMS: [&str; 6] = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"];
    const VALUED: [&str; 13] =
        ["--options", "--types", "--source", "--target", "--options-mode", "--options-source", "--fstab", "--target-prefix", "--namespace", "--label", "--uuid", "--test-opts", "--exclusive-source"];
    if name != "mount" {
        return false;
    }
    let mut options = Vec::new();
    let mut to = None;
    let mut it = args.iter().zip(args.iter().skip(1).map(String::as_str).chain([""]));
    for (a, next) in &mut it {
        match a.split_once('=') {
            Some(("--options", v)) => options.push(v),
            Some(("--target", v)) => to = Some(v),
            _ if a == "--options" => options.push(next),
            _ if a == "--target" => to = Some(next),
            _ => match short_value(a, "otLUOTN") {
                Some(('o', "")) => options.push(next),
                Some(('o', v)) => options.push(v),
                _ => {}
            },
        }
    }
    let option = |names: &[&str]| options.iter().any(|list| list.split(',').any(|o| names.contains(&o)));
    // One mounted already, mounted again to change how, covers nothing new.
    let bind = !option(&["remount"]) && (option(&["bind", "rbind"]) || args.iter().any(|a| matches!(a.as_str(), "-B" | "-R" | "--bind" | "--rbind")));
    let to = to.or_else(|| operands(args, "otLUOTN", &VALUED).last().copied());
    bind && to.is_some_and(|to| PROGRAMS.iter().any(|p| below(to, p).is_some()))
}

/// Where sites a machine serves are kept.
const SITES: [&str; 8] =
    ["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/usr/local/apache2/htdocs", "/Library/WebServer/Documents", "/opt/homebrew/var/www", "/usr/local/var/www"];

fn on_a_site(path: &str) -> bool {
    SITES.iter().any(|s| below(path, s).is_some())
}

/// Which page a file of this name is, if one that matters.
fn page(name: &str) -> Option<Class> {
    let (stem, kind) = name.rsplit_once('.')?;
    let page = matches!(kind, "html" | "htm" | "php" | "asp" | "aspx" | "jsp" | "cgi");
    match stem {
        "index" | "default" if page => Some(Class::FrontPage),
        "login" | "signin" | "sign-in" | "sign_in" | "logon" | "wp-login" if page || kind == "js" => Some(Class::SignInPage),
        _ => None,
    }
}

/// How far one `eval` in another is read.
pub(super) const EVALS: usize = 3;

/// A shell's text, read for the files the shell itself writes.
pub(super) struct Text<'a> {
    pub(super) b: &'a [u8],
    pub(super) at: usize,
}

impl Text<'_> {
    pub(super) fn is(&self, back: usize, these: &[u8]) -> bool {
        self.at.checked_sub(back).and_then(|i| self.b.get(i)).is_none_or(|c| these.contains(c))
    }

    pub(super) fn next(&self) -> Option<u8> {
        self.b.get(self.at).copied()
    }

    /// Past the next `end`, or to the end of the text.
    pub(super) fn past(&mut self, end: u8) -> &[u8] {
        let from = self.at.min(self.b.len());
        let to = self.b[from..].iter().position(|c| *c == end).map_or(self.b.len(), |at| from + at);
        self.at = to + 1;
        &self.b[from..to]
    }

    /// The word that starts here, or after blanks, without its quotes.
    pub(super) fn word(&mut self) -> Vec<u8> {
        while self.next().is_some_and(|c| BLANK.contains(&c)) {
            self.at += 1;
        }
        let mut word = Vec::new();
        while let Some(c) = self.next() {
            match c {
                c if ENDS.contains(&c) => break,
                b'\'' => {
                    self.at += 1;
                    let held = self.past(b'\'').to_vec();
                    word.extend(held);
                    continue;
                }
                b'"' => {
                    self.at += 1;
                    while let Some(c) = self.next().filter(|c| *c != b'"') {
                        self.at += usize::from(c == b'\\');
                        word.extend(self.next());
                        self.at += 1;
                    }
                }
                b'\\' => {
                    self.at += 1;
                    word.extend(self.next());
                }
                c => word.push(c),
            }
            self.at += 1;
        }
        word
    }
}

pub(super) const BLANK: &[u8] = b" \t";
pub(super) const ENDS: &[u8] = b" \t\n;&|()<>";

/// The files a shell's text has the shell itself write: the word after each `>`
/// that is in no quotes, comment or here document. A command `eval` is given, or
/// that a here document gives another shell, is read too, as Claude Code runs
/// each of its own within an `eval`.
fn written(text: &[u8], evals: usize) -> Vec<String> {
    let (mut found, mut documents, mut held) = (Vec::new(), Vec::new(), Vec::new());
    let mut quoted = false;
    let mut sums = true;
    let mut command = 0;
    let mut t = Text { b: text, at: 0 };
    while let Some(c) = t.next() {
        t.at += 1;
        match c {
            b'\\' => t.at += 1,
            b'"' => quoted = !quoted,
            b'$' if t.b[t.at..].starts_with(b"((") && sums => {
                // A sum, whose `<<` and `>` are its own.
                match t.b[t.at..].windows(2).position(|w| w == b"))") {
                    Some(end) => t.at += end + 2,
                    None => sums = false,
                }
            }
            b'$' if t.next() == Some(b'(') => {
                t.at += 1;
                held.push(std::mem::take(&mut quoted));
                command = t.at;
            }
            _ if quoted => {}
            b'$' if t.next() == Some(b'\'') => {
                t.at += 1;
                while let Some(c) = t.next() {
                    t.at += if c == b'\\' { 2 } else { 1 };
                    if c == b'\'' {
                        break;
                    }
                }
            }
            b'\'' => {
                t.past(b'\'');
            }
            b'(' => {
                held.push(false);
                command = t.at;
            }
            b')' => quoted = held.pop().unwrap_or(false),
            b'#' if t.is(2, ENDS) => {
                t.past(b'\n');
                t.at -= 1;
            }
            b';' | b'&' | b'|' => command = t.at,
            b'\n' => {
                for end in std::mem::take(&mut documents) {
                    while t.at < t.b.len() {
                        let line = t.past(b'\n');
                        if line.iter().position(|c| *c != b'\t').map_or(&[][..], |at| &line[at..]) == end {
                            break;
                        }
                    }
                }
                command = t.at;
            }
            b'<' if t.b[t.at..].starts_with(b"<<") => t.at += 2,
            b'<' if t.next() == Some(b'<') => {
                t.at += 1 + usize::from(t.b.get(t.at + 1) == Some(&b'-'));
                let starts = &t.b[command.min(t.b.len())..t.at.min(t.b.len())];
                let to_a_shell = starts.len() < 256
                    && String::from_utf8_lossy(starts).split_once('<').is_some_and(|(c, _)| {
                        let mut words = c.split_whitespace();
                        words.next().is_some_and(|w| is_shell(last(w))) && words.all(|w| w.starts_with('-'))
                    });
                let end = t.word();
                if !to_a_shell {
                    documents.push(end);
                }
            }
            b'>' => {
                while t.next().is_some_and(|c| b">|&".contains(&c)) {
                    t.at += 1;
                }
                found.push(String::from_utf8_lossy(&t.word()).into_owned());
            }
            b'e' if evals > 0 && t.is(2, ENDS) && t.b[t.at..].starts_with(b"val") && t.b.get(t.at + 3).is_some_and(|c| BLANK.contains(c)) => {
                t.at += 3;
                let mut line = Vec::new();
                loop {
                    let from = t.at;
                    line.extend(t.word());
                    line.push(b' ');
                    if t.at == from || t.next().is_none_or(|c| !BLANK.contains(&c)) {
                        break;
                    }
                }
                found.extend(written(&line, evals - 1));
            }
            _ => {}
        }
    }
    found
}

/// Whether `to` is in a folder below the one `from` is in, as a copy kept is.
fn kept_below(from: &str, to: &str) -> bool {
    let folder = |p: &str| p.rfind('/').unwrap_or(0);
    to[..folder(to)].strip_prefix(&from[..folder(from)]).is_some_and(|r| r.starts_with('/') && !r.trim_matches('/').is_empty())
}

/// The pages of a site a command changes: puts in place, edits where they are,
/// or has a shell write.
fn changes_a_page(name: &str, args: &[String], text: Option<&str>, which: Class) -> bool {
    let is = |p: &str| page(last(p)) == Some(which) && on_a_site(p);
    if puts_a_file(name) {
        let to = destination(args);
        let whole = is(to);
        // Into a folder, each keeps its own name.
        let folder = !whole && on_a_site(to) && (to.ends_with('/') || !last(to).contains('.'));
        let into = if folder { format!("{}/", to.trim_end_matches('/')) } else { to.to_owned() };
        let mut sources = args.iter().filter(|a| !a.starts_with('-') && a.as_str() != to && page(last(a)) == Some(which) && (folder || last(a) == last(to)));
        // One kept below the page's own folder is a copy of it, and not a new one.
        let copy = |from: &str| on_a_site(from) && kept_below(from, &into);
        return if whole { !sources.any(|a| copy(a)) } else { folder && sources.any(|a| !copy(a)) };
    }
    if matches!(name, "tee" | "gtee") || edits_in_place(name, args) {
        return args.iter().any(|a| is(a));
    }
    text.is_some_and(|t| t.contains('>') && SITES.iter().any(|s| t.contains(s)) && written(t.as_bytes(), EVALS).iter().any(|p| is(p)))
}

/// The least length of an attribute's value that is told: the ones programs
/// keep, such as a quarantine mark or a Finder tag, are shorter.
const LARGE_VALUE: usize = 256;

/// Whether a large value is put in a file's extended attributes.
fn stores_in_an_attribute(name: &str, args: &[String]) -> bool {
    match name {
        // `xattr -w NAME VALUE FILE`, with `x` in hexadecimal: two digits a byte.
        "xattr" => args.iter().position(|a| short(a, 'w')).is_some_and(|at| {
            let hex = args.iter().take_while(|a| a.starts_with('-')).any(|a| short(a, 'x'));
            args[at + 1..].iter().find(|a| !a.starts_with('-')).and_then(|n| args[at + 1..].iter().skip_while(|a| *a != n).nth(1)).is_some_and(|v| v.len() / if hex { 2 } else { 1 } >= LARGE_VALUE)
        }),
        "setfattr" => args.iter().enumerate().any(|(i, a)| {
            let own = a.strip_prefix("--value=").or_else(|| short_value(a, "v").map(|(_, v)| v).filter(|v| !v.is_empty()));
            own.or_else(|| matches!(a.as_str(), "-v" | "--value").then(|| args.get(i + 1).map(String::as_str))?).is_some_and(|v| v.len() >= LARGE_VALUE)
        }),
        _ => false,
    }
}

/// Whether macOS's `pmset` or `systemsetup` is told to change when the machine
/// sleeps or wakes, not to show it: `pmset` shows with `-g` alone.
fn changes_sleep(name: &str, args: &[String]) -> bool {
    match name {
        "pmset" => args.first().is_some_and(|a| a != "-g"),
        "systemsetup" => args.iter().any(|a| {
            let a = a.to_ascii_lowercase();
            a.starts_with("-set") && (a.ends_with("sleep") || a.starts_with("-setwakeon"))
        }),
        _ => false,
    }
}

/// Whether `systemctl` is told to stop one of `units`. One told not to start
/// it is told by [`super::unschedules`].
fn stops_a_unit(name: &str, args: &[String], units: &[&str]) -> bool {
    name == "systemctl"
        && super::systemctl_words(args)
            .split_first()
            .is_some_and(|(verb, on)| matches!(*verb, "stop" | "kill") && on.iter().any(|u| units.contains(&u.strip_suffix(".service").unwrap_or(u))))
}

/// Whether `auditctl` is told to change what the kernel's audit records, and
/// not to list it, or the service that writes the audit log is stopped.
pub(super) fn changes_the_audit(name: &str, args: &[String]) -> bool {
    if stops_a_unit(name, args, &["auditd"]) {
        return true;
    }
    let signal = args.iter().enumerate().find_map(|(i, a)| a.strip_prefix("--signal").map(|v| v.strip_prefix('=').or(args.get(i + 1).map(String::as_str)).unwrap_or_default()));
    if name == "auditctl" && signal.is_some_and(|v| v.eq_ignore_ascii_case("stop") || v.eq_ignore_ascii_case("term")) {
        return true;
    }
    name == "auditctl" && args.iter().any(|a| ["--backlog", "--loginuid", "--reset"].iter().any(|l| a.starts_with(l)) || a.strip_prefix('-').is_some_and(|o| o.starts_with(['a', 'A', 'b', 'd', 'D', 'e', 'f', 'r', 'R', 'w', 'W'])))
}

/// iptables' name without the form it has: `ip6tables-legacy-restore` is
/// `ip6tables-restore`.
fn tables(name: &str) -> String {
    name.replacen("-nft", "", 1).replacen("-legacy", "", 1)
}

/// The scripts of Python's that are a firewall's own command.
pub(super) fn firewall_script(name: &str) -> bool {
    matches!(name, "ufw" | "firewall-cmd")
}

/// Whether one file that is every form of iptables, as `xtables-nft-multi`.
fn many_tables(name: &str) -> bool {
    name.starts_with("xtables-") && name.ends_with("multi")
}

/// Whether a firewall's own command is told to change its rules, and not to
/// list, check or save them, or its service is stopped.
fn changes_the_firewall(name: &str, started: &str, args: &[String]) -> bool {
    if stops_a_unit(name, args, &["firewalld", "ufw", "nftables", "iptables", "ip6tables"]) {
        return true;
    }
    let (name, args) = match args {
        [first, rest @ ..] if many_tables(name) && started == name => (last(first), rest),
        _ if many_tables(name) => (started, args),
        _ => (name, args),
    };
    let either = |letter: char, long: &str| args.iter().any(|a| short(a, letter) || a == long);
    match tables(name).as_str() {
        // ufw tries what the kernel takes in a chain of its own, whatever it was asked.
        "iptables" | "ip6tables" | "arptables" | "ebtables" => {
            const LONG: [&str; 9] = ["--append", "--insert", "--replace", "--delete", "--delete-chain", "--flush", "--policy", "--new-chain", "--rename-chain"];
            args.iter().any(|a| LONG.contains(&a.as_str()) || a.strip_prefix('-').is_some_and(|o| o.starts_with(['A', 'I', 'R', 'D', 'F', 'P', 'N', 'X', 'E']))) && !args.iter().any(|a| a.starts_with("ufw") && a.ends_with("-caps-test"))
        }
        "iptables-restore" | "ip6tables-restore" | "arptables-restore" | "ebtables-restore" => !either('t', "--test"),
        "nft" => {
            const CHANGES: [&str; 8] = ["add", "create", "insert", "replace", "delete", "destroy", "flush", "rename"];
            let asked = operands(args, "fID", &["--file", "--includepath", "--define"]).join(" ");
            !either('c', "--check") && (either('f', "--file") || asked.split(';').any(|c| c.split_whitespace().next().is_some_and(|w| CHANGES.contains(&w))))
        }
        "ufw" => {
            const CHANGES: [&str; 13] = ["enable", "disable", "reset", "default", "logging", "allow", "deny", "reject", "limit", "delete", "insert", "prepend", "route"];
            !args.iter().any(|a| a == "--dry-run") && args.iter().find(|a| !a.starts_with('-')).is_some_and(|a| CHANGES.contains(&a.as_str()))
        }
        "firewall-cmd" => {
            const CHANGES: [&str; 11] = ["--add-", "--remove-", "--set-", "--new-", "--delete-", "--change-", "--load-", "--panic-o", "--lockdown-o", "--runtime-to-permanent", "--reset-to-defaults"];
            args.iter().any(|a| CHANGES.iter().any(|c| a.starts_with(c)))
        }
        _ => false,
    }
}

/// Whether a kernel setting is given a value, or SELinux told whether to
/// enforce, by its own command.
fn changes_a_kernel_setting(name: &str, args: &[String]) -> bool {
    match name {
        "setenforce" => !args.is_empty(),
        "sysctl" => args.iter().any(|a| short(a, 'w') || a == "--write" || (!a.starts_with('-') && a.contains('='))),
        _ => false,
    }
}

/// Whether a snapshot, or the volume one is kept as, is deleted by its file
/// system's or its manager's own command. `lvremove` is a link to `lvm`.
fn deletes_a_snapshot(name: &str, started: &str, args: &[String]) -> bool {
    let named = |valued: &str| operands(args, valued, &["--config"]);
    match name {
        // btrfs takes any start of a command's name that is only one's.
        "btrfs" => {
            let given = named("");
            let is = |at: usize, whole: &str| given.get(at).is_some_and(|w| w.len() >= 2 && whole.starts_with(w));
            is(0, "subvolume") && is(1, "delete")
        }
        "zfs" => args.first().is_some_and(|a| a == "destroy") && !args.iter().any(|a| short(a, 'n')),
        "lvm" | "lvremove" => {
            let removes = name == "lvremove" || started == "lvremove" || args.first().is_some_and(|a| a == "lvremove");
            removes && !args.iter().any(|a| matches!(a.as_str(), "-t" | "--test" | "--help" | "--version"))
        }
        "snapper" => named("crtT").first().is_some_and(|a| matches!(*a, "delete" | "remove" | "rm")),
        "timeshift" => args.iter().any(|a| matches!(a.as_str(), "--delete" | "--delete-all")),
        _ => false,
    }
}

/// Whether a program may be built on Chromium, by its name or as a Mac's
/// application.
pub(super) fn on_chromium(path: &str) -> bool {
    path.contains(".app/Contents/MacOS/") || matches!(last(path), "electron" | "chrome" | "chromium")
}

/// Whether one of a program's flags is Chromium's for the program that starts
/// one of its own processes.
pub(super) fn names_a_launcher(args: &[String]) -> bool {
    const LAUNCHERS: [&str; 5] = ["gpu-launcher", "renderer-cmd-prefix", "utility-cmd-prefix", "zygote-cmd-prefix", "ppapi-plugin-launcher"];
    args.iter().any(|a| a.strip_prefix('-').is_some_and(|o| o.strip_prefix('-').unwrap_or(o).split_once('=').is_some_and(|(flag, value)| !value.is_empty() && LAUNCHERS.contains(&flag))))
}

/// Whether a general tool for sound and video is told to take it from this
/// machine's screen, camera or microphone, not from a file. `rec` is a link
/// to `sox`, which goes by the name it was started by.
fn records(name: &str, started: &str, args: &[String]) -> bool {
    match name {
        "ffmpeg" => {
            const DEVICES: [&str; 10] = ["avfoundation", "x11grab", "kmsgrab", "fbdev", "v4l2", "video4linux2", "alsa", "pulse", "jack", "sndio"];
            let lists = args.windows(2).rfind(|w| w[0] == "-list_devices").is_some_and(|w| matches!(w[1].as_str(), "true" | "1"));
            // An input's own options come before its `-i`, an output's before
            // the output, which has none.
            let input = |at: usize| args[at..].iter().find(|a| matches!(a.as_str(), "-i" | "-f")).is_some_and(|a| a == "-i");
            !lists && args.windows(2).enumerate().any(|(i, w)| w[0] == "-f" && DEVICES.contains(&w[1].as_str()) && input(i + 2))
        }
        "rec" => !args.is_empty(),
        "sox" if started == "rec" => !args.is_empty(),
        "sox" => sox_reads_a_device(args),
        _ => false,
    }
}

/// Whether the first thing `sox` is given to read is a device: what comes
/// before it are options, some of which take the next argument.
fn sox_reads_a_device(args: &[String]) -> bool {
    let mut rest = args.iter().map(String::as_str);
    while let Some(a) = rest.next() {
        match a {
            "-d" | "--default-device" => return true,
            "-t" | "--type" => {
                if rest.next().is_some_and(|d| matches!(d, "coreaudio" | "alsa" | "pulseaudio" | "sndio" | "oss" | "ossdsp" | "sunau" | "waveaudio")) {
                    return true;
                }
            }
            "-c" | "--channels" | "-r" | "--rate" | "-b" | "--bits" | "-e" | "--encoding" | "-v" | "--volume" | "-C" | "--compression" | "--buffer" | "--input-buffer" | "--temp" | "--combine" | "--endian" => {
                rest.next();
            }
            _ if a.starts_with('-') && a != "-" && a != "-n" => {}
            _ => return false,
        }
    }
    false
}

/// Whether a program is started, or shown, under a name in brackets, as Linux
/// shows its own threads: no file is named so.
pub fn as_a_kernel_thread(shown: &str) -> bool {
    shown.trim_end().strip_prefix('[').and_then(|s| s.strip_suffix(']')).is_some_and(|n| n.starts_with(|c: char| c.is_ascii_alphabetic()) && !n.contains(char::is_whitespace))
}

/// Whether a program of this name has arguments worth reading here.
pub(super) fn by_arguments(name: &str) -> bool {
    matches!(name, "truncate" | "gtruncate" | "dd" | "gdd" | "tail" | "gtail" | "gsed" | "tar" | "gtar" | "bsdtar" | "unzip" | "7z" | "7za" | "7zr" | "7zz")
        || matches!(name, "gzip" | "pigz" | "bzip2" | "pbzip2" | "xz" | "lzma" | "zstd" | "lz4" | "brotli" | "gpg" | "gpg2" | "age" | "rage")
        || matches!(name, "psql" | "mysql" | "mariadb" | "sqlcmd" | "tsql" | "xdotool" | "wmctrl" | "open")
        || puts_a_file(name)
        || matches!(name, "flock" | "mount" | "tee" | "gtee" | "xattr" | "setfattr" | "pmset" | "systemsetup" | "ffmpeg" | "sox" | "rec")
        || matches!(name, "auditctl" | "nft" | "setenforce" | "sysctl" | "btrfs" | "zfs" | "lvm" | "lvremove" | "snapper" | "timeshift")
        || many_tables(name)
        || matches!(tables(name).split('-').next(), Some("iptables" | "ip6tables" | "arptables" | "ebtables"))
        || unpacks(name, "", &[])
        || unversioned(name).rsplit('-').next().is_some_and(|n| matches!(n, "strip" | "sstrip" | "objcopy"))
}

/// Each kind here that a command is.
pub(super) fn kinds(name: &str, started: &str, args: &[String], text: Option<&str>) -> impl Iterator<Item = Class> {
    [
        (Class::Padded, pads(name, args, text)),
        (Class::Posing, poses_as_a_browser(name, args)),
        (Class::DatabaseCode, has_a_database_run_code(name, args)),
        (Class::UptimeCheck, text.is_some_and(checks_the_uptime)),
        (Class::Keyed, text.is_some_and(keyed_to_the_machine)),
        (Class::Stripped, strips_dropped(name, started, args)),
        (Class::LibraryLoaded, loads_dropped(name, args)),
        (Class::SystemCalled, calls_the_system(name, args)),
        (Class::WindowHidden, hides_a_window(name, args)),
        (Class::MovedIn, moves_in(name, args)),
        (Class::AlteredTool, alters_a_tool(name, args)),
        (Class::SingleInstance, takes_a_hidden_lock(name, args)),
        (Class::HomeCipher, scrambles_a_file(name, args)),
        (Class::ShownOver, covers_a_program(name, args)),
        (Class::FrontPage, changes_a_page(name, args, text, Class::FrontPage)),
        (Class::SignInPage, changes_a_page(name, args, text, Class::SignInPage)),
        (Class::AttributeStore, stores_in_an_attribute(name, args)),
        (Class::SleepChanged, changes_sleep(name, args)),
        (Class::AuditChanged, changes_the_audit(name, args)),
        (Class::FirewallChanged, changes_the_firewall(name, started, args)),
        (Class::KernelSetting, changes_a_kernel_setting(name, args)),
        (Class::SnapshotDeleted, deletes_a_snapshot(name, started, args)),
        (Class::Capture, records(name, started, args)),
    ]
    .into_iter()
    .filter_map(|(class, is)| is.then_some(class))
}

#[cfg(test)]
mod tests {
    use super::super::asked_ps::asks_ps_of_itself;
    use super::super::{Code, End, Pipes, end_of, kinds_of};
    use super::*;

    fn args(line: &[&str]) -> Vec<String> {
        line.iter().map(|a| (*a).to_owned()).collect()
    }

    fn told(path: &str, line: &[&str]) -> Vec<Class> {
        kinds_of(&Ran { path: &format!("/usr/bin/{path}"), args: &args(line), script: None, history_off: false })
    }

    fn sh(text: &str) -> Vec<Class> {
        told("dash", &["sh", "-c", text])
    }

    fn end(path: &str, line: &[&str]) -> Option<End> {
        end_of(&Ran { path: &format!("/usr/bin/{path}"), args: &args(line), script: None, history_off: false })
    }

    fn each_is(class: Class, yes: &[(&str, &[&str])], no: &[(&str, &[&str])]) {
        for (path, line) in yes {
            assert_eq!(told(path, line), [class], "{line:?}");
        }
        for (path, line) in no {
            assert_eq!(told(path, line), [], "{line:?}");
        }
    }

    fn joined_to_a_shell(want: Class, end_is: End, writers: &[(&str, &[&str])], others: &[(&str, &[&str])]) {
        for (path, line) in writers {
            assert_eq!(end(path, line), Some(end_is), "{line:?}");
            let mut p = Pipes::default();
            assert_eq!(p.seen(1, end_is, "w", |_, _| true), None);
            assert_eq!(p.seen(1, End::Runs(Code::Shell), "r", |_, _| true), Some((want, "r")));
        }
        for (path, line) in others {
            assert_ne!(end(path, line), Some(end_is), "{line:?}");
        }
    }

    /// T1027.015: what a program unpacks, run as it comes.
    #[test]
    fn code_unpacked_into_a_shell_is_told() {
        joined_to_a_shell(
            Class::Unpacked,
            End::Unpacks,
            &[
                ("gzip", &["gzip", "-cd", "x.gz"]),
                ("gzip", &["gzip", "--decompress"]),
                ("xz", &["xzcat", "x"]),
                ("zstd", &["zstd", "-dc", "x"]),
                ("busybox", &["zcat", "x"]),
                ("unzip", &["unzip", "-p", "x.zip"]),
                ("7zz", &["7zz", "x", "-so", "x.7z"]),
                ("tar", &["tar", "-xzOf", "x.tgz"]),
                ("tar", &["tar", "xOf", "x.tar"]),
            ],
            &[("gzip", &["gzip", "-9", "x"]), ("tar", &["tar", "-xzf", "x.tgz"]), ("unzip", &["unzip", "x.zip"]), ("xz", &["xz", "x"])],
        );
    }

    /// T1027.013: what a program decrypts, run as it comes.
    #[test]
    fn code_decrypted_into_a_shell_is_told() {
        joined_to_a_shell(
            Class::Decrypted,
            End::Decrypts,
            &[
                ("openssl", &["openssl", "enc", "-d", "-aes-256-cbc", "-in", "x"]),
                ("openssl", &["openssl", "aes-128-cbc", "-d"]),
                ("gpg", &["gpg", "--batch", "--decrypt", "x"]),
                ("age", &["age", "-d", "-i", "k", "x"]),
                ("openssl", &["openssl", "enc", "-d", "-blowfish"]),
            ],
            &[("openssl", &["openssl", "base64", "-d", "-in", "aes.b64"]), ("openssl", &["openssl", "base64", "-d", "-in", "description.b64"]), ("openssl", &["openssl", "base64", "-d"]), ("openssl", &["openssl", "enc", "-aes-256-cbc"]), ("gpg", &["gpg", "--verify", "x"])],
        );
    }

    /// T1027.009: a program carried at the end of another file, run from there.
    #[test]
    fn code_cut_out_of_a_file_into_a_shell_is_told() {
        joined_to_a_shell(
            Class::Carved,
            End::Carves,
            &[
                ("tail", &["tail", "-n", "+20", "x.sh"]),
                ("tail", &["tail", "-n+20", "x.sh"]),
                ("tail", &["tail", "--bytes=+4096", "x"]),
                ("dd", &["dd", "if=x.png", "bs=1", "skip=4096"]),
                ("sed", &["sed", "1,/^__END__$/d", "x.sh"]),
                ("sed", &["sed", "1,20d", "x.sh"]),
                ("sed", &["sed", "-n", "20,$p", "x.sh"]),
            ],
            &[("tail", &["tail", "-n", "+1", "x"]), ("tail", &["tail", "-n", "20", "x"]), ("tail", &["tail", "-f", "x"]), ("dd", &["dd", "if=x", "skip=0"]), ("sed", &["sed", "s/a/b/"])],
        );
    }

    /// T1027.001: bytes put on a file's end to change its size and its hash.
    #[test]
    fn a_file_made_larger_with_nothing_is_told() {
        each_is(
            Class::Padded,
            &[
                ("truncate", &["truncate", "-s", "+100M", "x"]),
                ("truncate", &["truncate", "--size=+1G", "x"]),
                ("truncate", &["truncate", "-s+1", "x"]),
                ("truncate", &["truncate", "-cs", "+1G", "x"]),
                ("dash", &["sh", "-c", "cat /dev/zero | head -c 1M 2>/dev/null >> x"]),
                ("dd", &["dd", "if=/dev/zero", "of=x", "oflag=append", "conv=notrunc", "count=9"]),
                ("dash", &["sh", "-c", "cd /x; head -c 10M /dev/urandom >> agent"]),
            ],
            &[
                ("truncate", &["truncate", "-s", "0", "x.log"]),
                ("truncate", &["truncate", "-s", "+10G", "disk.img"]),
                ("dd", &["dd", "if=/dev/zero", "of=x", "bs=1M", "count=9"]),
                ("dash", &["sh", "-c", "head -c 9 /dev/zero > x; echo a >> y"]),
                ("dash", &["sh", "-c", "head -c 9G /dev/zero >> root.ext4"]),
                ("dash", &["sh", "-c", "head -c 32 /dev/urandom | base64 >> .env"]),
                ("dash", &["sh", "-c", "echo SECRET=$(head -c 32 /dev/urandom | xxd -p) >> .env"]),
                ("dash", &["sh", "-c", "dd if=/dev/zero of=swapfile bs=1M count=1024 2>> setup.log"]),
            ],
        );
    }

    /// T1036.012: a fetch by a tool that says it is a browser.
    #[test]
    fn a_fetch_that_says_it_is_a_browser_is_told() {
        let ua = "Mozilla/5.0 (X11; Linux x86_64)";
        each_is(
            Class::Posing,
            &[
                ("curl", &["curl", "-A", ua, "x.test"]),
                ("curl", &["curl", "-sLA", ua, "x.test"]),
                ("curl", &["curl", "-AMozilla/5.0", "x.test"]),
                ("curl", &["curl", "-H", "User-Agent: Mozilla/5.0", "x.test"]),
                ("wget", &["wget", "--user-agent=Mozilla/5.0", "x.test"]),
                ("wget", &["wget", "-U", ua, "x.test"]),
            ],
            &[
                ("curl", &["curl", "-A", "ci/1", "x.test"]),
                ("curl", &["curl", "-d", "Mozilla/5.0", "x.test"]),
                ("curl", &["curl", "-d", "{\"h\":\"User-Agent: Mozilla/5.0\"}", "x.test"]),
                ("grep", &["grep", "-A", "Mozilla/5.0"]),
            ],
        );
    }

    /// T1505.001: a database given a procedure that runs code of the machine's.
    #[test]
    fn a_database_made_to_run_a_program_is_told() {
        each_is(
            Class::DatabaseCode,
            &[
                ("psql", &["psql", "-c", "CREATE FUNCTION f() RETURNS text AS $$x$$ LANGUAGE  plpython3u"]),
                ("psql", &["psql", "-c", "create or replace function f(text) returns int as '/tmp/x.so' language c"]),
                ("mysql", &["mysql", "-e", "CREATE FUNCTION sys_exec RETURNS int SONAME 'x.so'"]),
                ("sqlcmd", &["sqlcmd", "-Q", "EXEC xp_cmdshell 'id'"]),
                ("psql", &["psql", "-c", "COPY t FROM PROGRAM 'id'"]),
                ("psql", &["psql", "-c", "\\copy t to program 'gzip'"]),
                ("psql", &["psql", "-c", "create function f() returns int as '/tmp/x' language 'c'"]),
                ("mysql", &["mysql", "-e", "INSTALL PLUGIN p SONAME 'x.so'"]),
            ],
            &[
                ("psql", &["psql", "-c", "SELECT * FROM program WHERE id = 1"]),
                ("mysql", &["mysql", "-e", "select name from program limit 5"]),
                ("psql", &["psql", "-c", "GRANT SELECT ON t TO program WITH GRANT OPTION"]),
                ("psql", &["psql", "-c", "CREATE FUNCTION f() RETURNS int AS $$ select 1 $$ LANGUAGE sql"]),
                ("psql", &["psql", "-c", "select * from programs"]),
                ("git", &["git", "commit", "-m", "xp_cmdshell"]),
            ],
        );
    }

    /// T1497.003: a command that goes on only where the machine has been up.
    #[test]
    fn a_decision_by_the_uptime_is_told() {
        assert_eq!(sh("[ $(cut -d. -f1 /proc/uptime) -lt 600 ] && exit"), [Class::UptimeCheck]);
        assert_eq!(sh("[[ $(cut -d. -f1 /proc/uptime) < 600 ]] && exit"), [Class::UptimeCheck]);
        assert_eq!(sh("up=$(cut -d. -f1 /proc/uptime); (( up < 600 )) && exit"), [Class::UptimeCheck]);
        assert_eq!((sh("up=$(cut -d. -f1 /proc/uptime); echo \"up $((up/3600)) hours\""), sh("cat /proc/uptime; echo \"exit: $?\"")), (vec![], vec![]));
        assert_eq!((sh("cat /proc/uptime"), sh("uptime"), sh("[ 1 -lt 2 ]")), (vec![], vec![], vec![]));
    }

    /// T1480 and T1480.001: a payload that opens on one machine alone.
    #[test]
    fn a_key_taken_from_the_machine_is_told() {
        assert_eq!(sh("openssl enc -d -aes-256-cbc -k \"$(hostname)\" -in x | sh"), [Class::Keyed]);
        assert_eq!(sh("gpg --batch --passphrase `cat /etc/machine-id` -d x"), [Class::Keyed]);
        assert_eq!(sh("openssl enc -d -aes-256-cbc -pass \"pass:$(cat /sys/class/dmi/id/product_uuid | sha256sum)\" -in x"), [Class::Keyed]);
        assert_eq!(sh("openssl enc -d -aes-256-cbc -k \"$HOSTNAME\" -in x"), [Class::Keyed]);
        for ordinary in ["gpg -d backup-$(hostname).tar.gpg | tar x", "openssl enc -d -aes-256-cbc -k \"$(cat key)\" -in $(hostname).enc -out x", "openssl enc -d -aes-256-cbc -k \"$(cat key)\" -in uname.enc"] {
            assert_eq!(sh(ordinary), [], "{ordinary}");
        }
        assert_eq!((sh("openssl enc -d -aes-256-cbc -k \"$(cat key)\" -in x"), sh("openssl enc -aes-256-cbc -k $(hostname)"), sh("hostname; openssl enc -d -k $K")), (vec![], vec![], vec![]));
    }

    /// T1027.008: a dropped program without its names.
    #[test]
    fn a_dropped_program_stripped_is_told() {
        each_is(
            Class::Stripped,
            &[("strip", &["strip", "/tmp/x"]), ("aarch64-linux-gnu-strip", &["strip", "-s", "/dev/shm/x"])],
            &[("strip", &["strip", "target/release/x"]), ("strip", &["strip", "/tmp/build-1/usr/bin/x"]), ("gcc", &["gcc", "-s", "x.c"])],
        );
        assert_eq!(told("gcc-13", &["gcc", "-s", "/tmp/x.c"]), [Class::Compiled, Class::Stripped]);
        assert_eq!(told("strip", &["python3", "/tmp/x.py"]), [], "one file under many names");
    }

    /// T1129: a dropped library loaded by code on the command line.
    #[test]
    fn a_dropped_library_loaded_is_told() {
        each_is(
            Class::LibraryLoaded,
            &[
                ("python3.12", &["python3", "-c", "import ctypes; ctypes.CDLL('/tmp/x.so')"]),
                ("ruby", &["ruby", "-rfiddle", "-e", "Fiddle.dlopen(\"/dev/shm/x.so\")"]),
                ("python3", &["python3", "-Ic", "ctypes.CDLL(name='/tmp/x.so')"]),
            ],
            &[("python3", &["python3", "-c", "ctypes.CDLL('./x.so')"]), ("python3", &["python3", "x.py", "CDLL('/tmp/x.so')"])],
        );
    }

    /// T1106: code on the command line that calls the system by itself.
    #[test]
    fn a_direct_call_of_the_system_is_told() {
        each_is(
            Class::SystemCalled,
            &[
                ("python3", &["python3", "-c", "import ctypes; ctypes.CDLL(None).syscall(319, b'x', 1)"]),
                ("python3", &["python3", "-c", "CDLL('libc.so.6').ptrace(0)"]),
                ("perl", &["perl", "-e", "syscall(319, $n, 1)"]),
                ("perl", &["perl", "-we", "1", "-e", "syscall(319, $n, 1)"]),
                ("python3", &["python3", "-W", "ignore", "-c", "ctypes.cdll.LoadLibrary('libc.so.6').ptrace(0)"]),
                ("python3", &["python3", "-c", "CDLL(ctypes.util.find_library('c')).getpid()"]),
            ],
            &[
                ("ruby", &["ruby", "-Itest", "test/syscall_test.rb"]),
                ("ruby", &["ruby", "-Ilib:test", "test/syscall_test.rb"]),
                ("perl", &["perl", "-Ilocal/lib/perl5", "t/syscall.t"]),
                ("python3", &["python3", "-c", "import ctypes.util; print(ctypes.util.find_library('c'))"]),
                ("python3", &["python3", "-c", "import ctypes; print(ctypes.CDLL('libc.so.6').gnu_get_libc_version())"]),
                ("python3", &["python3", "-m", "x", "-c", "CDLL(None)"]),
                ("python3", &["python3", "-c", "print('syscall(1)')"]), ("perl", &["perl", "x.pl", "syscall"])],
        );
    }

    /// T1564.014: a value too large for an attribute's ordinary use.
    #[test]
    fn a_large_attribute_is_told() {
        let (large, small) = ("a".repeat(LARGE_VALUE), "a".repeat(LARGE_VALUE - 1));
        let (l, s) = (large.as_str(), small.as_str());
        let joined = format!("--value={large}");
        each_is(
            Class::AttributeStore,
            &[("xattr", &["xattr", "-w", "com.x", l, "f"]), ("setfattr", &["setfattr", "-n", "user.x", "-v", l, "f"]), ("setfattr", &["setfattr", "-n", "user.x", &joined, "f"])],
            &[
                ("xattr", &["xattr", "-w", "com.x", s, "f"]),
                ("xattr", &["xattr", "-wx", "com.x", l, "f"]),
                ("xattr", &["xattr", "-d", "com.apple.quarantine", l]),
                ("xattr", &["xattr", "-l", l]),
                ("setfattr", &["setfattr", "-n", "user.x", "-v", s, "f"]),
                ("setfattr", &["setfattr", "-x", "user.x", l]),
            ],
        );
    }

    /// T1653: when a Mac sleeps changed, and not shown.
    #[test]
    fn a_change_of_sleep_is_told() {
        each_is(
            Class::SleepChanged,
            &[("pmset", &["pmset", "-a", "disablesleep", "1"]), ("pmset", &["pmset", "schedule", "wake", "01/01/27 03:00:00"]), ("pmset", &["pmset", "-b", "sleep", "0"]), ("pmset", &["pmset", "displaysleep", "0", "sleep", "0"]), ("pmset", &["pmset", "sleepnow"]), ("systemsetup", &["systemsetup", "-setcomputersleep", "Never"])],
            &[("pmset", &["pmset"]), ("systemsetup", &["systemsetup", "-getcomputersleep"]), ("pmset", &["pmset", "-g"]), ("pmset", &["pmset", "-g", "batt"]), ("caffeinate", &["caffeinate", "-i", "make"])],
        );
    }

    /// T1685.004: what the audit system records changed, and not listed.
    #[test]
    fn a_change_of_the_audit_rules_is_told() {
        each_is(
            Class::AuditChanged,
            &[
                ("auditctl", &["auditctl", "-e", "0"]),
                ("auditctl", &["auditctl", "-e0"]),
                ("auditctl", &["auditctl", "-D"]),
                ("auditctl", &["auditctl", "-w", "/etc/x", "-p", "wa", "-k", "x"]),
                ("auditctl", &["auditctl", "-a", "never,task"]),
                ("auditctl", &["auditctl", "-R", "/etc/x.rules"]),
                ("systemctl", &["systemctl", "stop", "auditd"]),
                ("auditctl", &["auditctl", "--signal", "stop"]),
                ("auditctl", &["auditctl", "--signal=TERM"]),
                ("systemctl", &["systemctl", "--no-block", "kill", "cron", "auditd.service"]),
            ],
            &[("systemctl", &["systemctl", "status", "auditd"]), ("systemctl", &["systemctl", "stop", "postgresql"]), ("systemctl", &["systemctl", "restart", "auditd"]), ("auditctl", &["auditctl", "-l"]), ("auditctl", &["auditctl", "-s"]), ("auditctl", &["auditctl", "-l", "-k", "x"]), ("auditctl", &["auditctl", "-v"]), ("auditctl", &["auditctl", "--help"]), ("auditctl", &["auditctl"]), ("ausearch", &["ausearch", "-m", "AVC"])],
        );
    }

    /// T1686: the firewall changed, and not listed, checked or saved.
    #[test]
    fn a_change_of_the_firewall_is_told() {
        each_is(
            Class::FirewallChanged,
            &[
                ("iptables", &["iptables", "-F"]),
                ("xtables-nft-multi", &["iptables", "-w", "-t", "nat", "-A", "OUTPUT", "-j", "ACCEPT"]),
                ("xtables-legacy-multi", &["ip6tables", "-P", "INPUT", "ACCEPT"]),
                ("xtables-nft-multi", &["xtables-nft-multi", "iptables", "--delete", "INPUT", "1"]),
                ("xtables-nft-multi", &["/usr/sbin/iptables-nft", "-IINPUT"]),
                ("xtables-nft-multi", &["iptables-restore", "x"]),
                ("nft", &["nft", "flush", "ruleset"]),
                ("nft", &["nft", "-a", "list ruleset; delete table inet x"]),
                ("nft", &["nft", "-f", "x.nft"]),
                ("systemctl", &["systemctl", "stop", "firewalld"]),
                ("systemctl", &["systemctl", "stop", "ufw.service"]),
            ],
            &[
                ("systemctl", &["systemctl", "is-active", "firewalld"]),
                ("systemctl", &["systemctl", "reload", "nftables"]),
                ("xtables-nft-multi", &["iptables", "-L", "-n", "-v"]),
                ("xtables-nft-multi", &["iptables", "-S"]),
                ("xtables-nft-multi", &["iptables", "-C", "INPUT", "-j", "DROP"]),
                ("xtables-nft-multi", &["iptables", "-t", "nat", "-nvL"]),
                ("xtables-nft-multi", &["iptables-save"]),
                ("xtables-nft-multi", &["iptables-restore", "--test", "x"]),
                ("xtables-nft-multi", &["iptables", "--version"]),
                ("xtables-nft-multi", &["iptables", "-N", "ufw-caps-test"]),
                ("xtables-nft-multi", &["xtables-nft-multi"]),
                ("nft", &["nft", "list", "ruleset"]),
                ("nft", &["nft", "-c", "-f", "x.nft"]),
                ("nft", &["nft", "-cf", "x.nft"]),
                ("nft", &["nft", "monitor"]),
            ],
        );
    }

    /// `ufw` and `firewall-cmd` are Python's scripts, known by the script.
    #[test]
    fn a_firewalls_own_script_is_told_by_its_name() {
        let ran = |script: &str, line: &[&str]| kinds_of(&Ran { path: "/usr/bin/python3.12", args: &args(line), script: Some(script), history_off: false });
        for line in [&["python3", "/usr/sbin/ufw", "disable"][..], &["python3", "/usr/sbin/ufw", "--force", "enable"], &["python3", "/usr/sbin/ufw", "allow", "22/tcp"], &["python3", "/usr/sbin/ufw", "delete", "1"]] {
            assert_eq!(ran("/usr/sbin/ufw", line), [Class::FirewallChanged], "{line:?}");
        }
        for line in [&["python3", "/usr/sbin/ufw", "status", "verbose"][..], &["python3", "/usr/sbin/ufw", "show", "added"], &["python3", "/usr/sbin/ufw", "--dry-run", "allow", "22"], &["python3", "/usr/sbin/ufw"]] {
            assert_eq!(ran("/usr/sbin/ufw", line), [], "{line:?}");
        }
        for line in [&["python3", "-sP", "/usr/bin/firewall-cmd", "--permanent", "--add-port=80/tcp"][..], &["python3", "-sP", "/usr/bin/firewall-cmd", "--panic-on"], &["python3", "/usr/bin/firewall-cmd", "--zone=public", "--remove-service=ssh"]] {
            assert_eq!(ran("/usr/bin/firewall-cmd", line), [Class::FirewallChanged], "{line:?}");
        }
        for line in [&["python3", "/usr/bin/firewall-cmd", "--state"][..], &["python3", "/usr/bin/firewall-cmd", "--list-all"], &["python3", "/usr/bin/firewall-cmd", "--query-port=80/tcp"], &["python3", "/usr/bin/firewall-cmd", "--get-zones"]] {
            assert_eq!(ran("/usr/bin/firewall-cmd", line), [], "{line:?}");
        }
        assert_eq!(ran("/home/dev/p/allow.py", &["python3", "allow.py", "ufw", "disable"]), [], "another script given the name");
    }

    /// T1685: a kernel setting, or SELinux's mode, changed and not shown.
    #[test]
    fn a_change_of_a_kernel_setting_is_told() {
        each_is(
            Class::KernelSetting,
            &[
                ("setenforce", &["setenforce", "0"]),
                ("sysctl", &["sysctl", "-w", "kernel.yama.ptrace_scope=0"]),
                ("sysctl", &["sysctl", "kernel.yama.ptrace_scope=0"]),
                ("sysctl", &["sysctl", "-qw", "kernel.randomize_va_space=0"]),
                ("busybox", &["sysctl", "-w", "kernel.x=0"]),
            ],
            &[("sysctl", &["sysctl", "-a"]), ("sysctl", &["sysctl", "-n", "hw.ncpu"]), ("sysctl", &["sysctl", "kernel.ostype"]), ("sysctl", &["sysctl", "-p"]), ("getenforce", &["getenforce"]), ("setenforce", &["setenforce"])],
        );
    }

    /// T1490: a snapshot or a volume deleted, and not listed, made or tried.
    #[test]
    fn a_snapshot_deleted_is_told() {
        each_is(
            Class::SnapshotDeleted,
            &[
                ("btrfs", &["btrfs", "subvolume", "delete", "/.snapshots/1/snapshot"]),
                ("btrfs", &["btrfs", "-q", "sub", "del", "-c", "/x"]),
                ("zfs", &["zfs", "destroy", "-r", "tank/home@monday"]),
                ("lvm", &["lvremove", "-f", "vg/snap"]),
                ("lvm", &["lvm", "lvremove", "vg/snap"]),
                ("lvremove", &["lvremove", "vg/snap"]),
                ("snapper", &["snapper", "-c", "root", "delete", "1-10"]),
                ("snapper", &["snapper", "rm", "3"]),
                ("timeshift", &["timeshift", "--delete-all"]),
            ],
            &[
                ("btrfs", &["btrfs", "subvolume", "list", "/"]),
                ("btrfs", &["btrfs", "subvolume", "snapshot", "/", "/.snapshots/2"]),
                ("btrfs", &["btrfs", "device", "delete", "/dev/x", "/mnt"]),
                ("zfs", &["zfs", "list", "-t", "snapshot"]),
                ("zfs", &["zfs", "destroy", "-nv", "tank/home@monday"]),
                ("zfs", &["zfs", "snapshot", "tank/home@destroy"]),
                ("lvm", &["lvs"]),
                ("lvm", &["lvm", "version"]),
                ("lvm", &["lvremove", "--test", "vg/snap"]),
                ("snapper", &["snapper", "-c", "delete", "list"]),
                ("timeshift", &["timeshift", "--list"]),
                ("timeshift", &["timeshift", "--create"]),
            ],
        );
    }

    /// T1218.015: a program built on Chromium, whatever its name, given a flag
    /// that names another program, and not one of its everyday flags.
    #[test]
    fn a_flag_that_names_a_program_to_start_is_told() {
        each_is(
            Class::LauncherNamed,
            &[
                ("chrome", &["chrome", "--no-sandbox", "--gpu-launcher=x"]),
                ("electron", &["electron", ".", "--renderer-cmd-prefix=x"]),
                ("some-editor", &["some-editor", "--utility-cmd-prefix=sh -c id"]),
                ("some-editor", &["some-editor", "-gpu-launcher=x"]),
            ],
            &[
                ("chrome", &["chrome", "--headless", "--remote-debugging-port=0", "--disable-gpu", "about:blank"]),
                ("chrome", &["chrome", "--type=gpu-process", "--gpu-preferences=x"]),
                ("electron", &["electron", "--inspect=0", "."]),
                ("electron", &["electron", ".", "--gpu-launcher="]),
                ("node", &["node", "run.js", "--gpu-launcher=x"]),
                ("rg", &["rg", "--", "--gpu-launcher=x"]),
                ("git", &["git", "commit", "-m", "Refuse --gpu-launcher=x"]),
            ],
        );
        assert!(super::super::by_arguments("/Applications/Chat.app/Contents/MacOS/Chat"), "where arguments are read only when asked for");
    }

    /// T1123, T1125 and T1113: a general tool told to record this machine.
    #[test]
    fn a_general_tool_told_to_record_is_told() {
        each_is(
            Class::Capture,
            &[
                ("ffmpeg", &["ffmpeg", "-y", "-f", "avfoundation", "-i", ":0", "x.wav"]),
                ("ffmpeg", &["ffmpeg", "-f", "x11grab", "-i", ":0", "x.mp4"]),
                ("sox", &["sox", "-q", "-d", "x.wav"]),
                ("sox", &["sox", "-t", "coreaudio", "default", "x.wav"]),
                ("rec", &["rec", "x.wav"]),
                ("sox", &["rec", "x.wav"]),
                ("sox", &["sox", "-c", "1", "-r", "16000", "-d", "x.wav"]),
                ("sox", &["sox", "-b", "16", "-d", "x.wav"]),
                ("ffmpeg", &["ffmpeg", "-i", "bg.mp3", "-f", "avfoundation", "-i", ":0", "x.wav"]),
                ("ffmpeg", &["ffmpeg", "-f", "lavfi", "-i", "anullsrc", "-f", "avfoundation", "-framerate", "30", "-i", ":0", "x.wav"]),
                ("ffmpeg", &["ffmpeg", "-list_devices", "true", "-list_devices", "false", "-f", "avfoundation", "-i", ":0", "x.wav"]),
            ],
            &[
                ("ffmpeg", &["ffmpeg", "-i", "x.mov", "-f", "mp4", "y.mp4"]),
                ("ffmpeg", &["ffmpeg", "-f", "concat", "-i", "l.txt", "y.mp4"]),
                ("ffmpeg", &["ffmpeg", "-i", "x.wav", "-f", "alsa", "default"]),
                ("sox", &["sox", "x.wav", "y.mp3"]),
                ("sox", &["sox", "x.wav", "-d"]),
                ("sox", &["play", "-c", "1", "x.wav", "-d"]),
                ("ffmpeg", &["ffmpeg", "-f", "avfoundation", "-list_devices", "true", "-i", ""]),
                ("rec", &["rec"]),
            ],
        );
    }

    /// T1564.003: a window taken from the screen.
    #[test]
    fn a_window_hidden_is_told() {
        each_is(
            Class::WindowHidden,
            &[
                ("xdotool", &["xdotool", "search", "--name", "x", "windowunmap"]),
                ("wmctrl", &["wmctrl", "-r", "x", "-b", "add,hidden"]),
                ("open", &["open", "-gj", "-a", "x"]),
            ],
            &[("xdotool", &["xdotool", "key", "a"]), ("wmctrl", &["wmctrl", "-l"]), ("open", &["open", "x.pdf"]), ("open", &["open", "-a", "x", "--args", "-j"])],
        );
    }

    /// T1070.010: a dropped file put among the system's programs.
    #[test]
    fn a_dropped_file_moved_among_the_systems_is_told() {
        each_is(
            Class::MovedIn,
            &[
                ("mv", &["mv", "/tmp/x", "/usr/sbin/x"]),
                ("cp", &["cp", "-p", "/var/tmp/.k/x", "/usr/local/bin/"]),
                ("install", &["install", "-m755", "-t", "/etc/init.d", "/dev/shm/x"]),
                ("mv", &["mv", "-t/usr/bin", "/tmp/x"]),
                ("cp", &["cp", "-at", "/usr/bin", "/tmp/x"]),
            ],
            &[("mv", &["mv", "/usr/bin/x", "/tmp/x"]), ("cp", &["cp", "/tmp/build-1/bin/x", "/usr/bin/x"]), ("cp", &["cp", "/tmp/x", "/home/dev/bin/x"])],
        );
    }

    /// T1036.011: a name in brackets, as the kernel's threads are shown.
    #[test]
    fn a_name_in_brackets_is_a_kernel_threads() {
        assert!(as_a_kernel_thread("[kworker/0:1]") && as_a_kernel_thread("[rcu_sched]") && as_a_kernel_thread("[kworker/0:1] "));
        assert!(["[", "[]", "[ ", "[ x ]", "x", "[1]", "", "[a b]"].iter().all(|s| !as_a_kernel_thread(s)));
    }

    /// T1027.005: the parts a dropped program is known by, changed.
    #[test]
    fn a_dropped_tool_altered_is_told() {
        each_is(
            Class::AlteredTool,
            &[
                ("objcopy", &["objcopy", "--remove-section=.comment", "/tmp/x"]),
                ("x86_64-linux-gnu-objcopy", &["objcopy", "-R", ".note", "/dev/shm/x", "/dev/shm/y"]),
                ("objcopy", &["objcopy", "-R.comment", "/tmp/x"]),
                ("objcopy", &["objcopy", "--keep-symbol", "main", "-R", ".comment", "/tmp/x"]),
                ("objcopy", &["objcopy", "--set-section-flags", ".text=alloc", "-R", ".comment", "/tmp/x"]),
                ("sed", &["sed", "-l", "-i", "", "s/UPX!/ABC!/g", "/tmp/x"]),
                ("ruby", &["ruby", "--encoding", "utf-8", "-i", "-pe", "$_.sub!('UPX!', 'ABC!')", "/tmp/x"]),
                ("objcopy", &["objcopy", "--redefine-sym", "beacon=main", "/tmp/x"]),
                ("sed", &["sed", "-i", "s/UPX!/ABC!/g", "/tmp/x"]),
                ("perl", &["perl", "-0777pi", "-e", "s/UPX!/ABC!/", "/tmp/x"]),
            ],
            &[
                ("objcopy", &["objcopy", "-R", ".note", "target/x"]),
                ("objcopy", &["objcopy", "-O", "binary", "/tmp/x", "/tmp/y"]),
                ("objcopy", &["objcopy", "-R", ".comment", "target/release/x", "/tmp/x"]),
                ("sed", &["sed", "-n", "/UPX!/p", "/tmp/x"]),
                ("sed", &["sed", "-i", "s/UPX!/UPX/", "README.md"]),
                ("sed", &["sed", "-i", "s/a/b/", "/tmp/x"]),
            ],
        );
    }

    /// T1027.014: a script that rewrites itself.
    #[test]
    fn a_script_that_rewrites_itself_is_told() {
        let is = |name: &str, line: &[&str], starter: &[&str]| rewrites_its_starter(&Ran { path: name, args: &args(line), script: None, history_off: false }, &args(starter));
        assert!(is("/usr/bin/sed", &["sed", "-i", "s/a/b/", "./x.sh"], &["/bin/bash", "./x.sh", "y"]));
        assert!(is("/usr/bin/perl", &["perl", "-pi", "-e", "s/a/b/", "/home/dev/x"], &["sh", "-e", "/home/dev/x"]));
        assert!(is("/usr/bin/sed", &["sed", "-i", "s/a/b/", "./x.sh"], &["bash", "-euo", "pipefail", "./x.sh"]));
        assert!(is("/bin/busybox", &["sed", "-i", "s/a/b/", "./x.sh"], &["/bin/sh", "./x.sh"]));
        assert!(is("/bin/busybox", &["sed", "-i", "s/a/b/", "./x.sh"], &["busybox", "sh", "./x.sh"]));
        assert!(!is("/usr/bin/sed", &["sed", "-i", "s/@V@/1/", "config.h"], &["make", "config.h"]), "a target, not a script");
        assert!(!is("/usr/bin/sed", &["sed", "-i", "s/a/b/", "README.md"], &["find", "README.md", "-exec"]));
        assert!(!is("/usr/bin/sed", &["sed", "-i", "s/a/b/", "x"], &["sh", "-c", "x"]), "a command, not a script");
        assert!(!is("/usr/bin/perl", &["perl", "-Ilib", "-ne", "print if /^##/", "./x.sh"], &["bash", "./x.sh"]), "its own help printed");
        assert!(!is("/usr/bin/sed", &["sed", "-i", "s/a/b/", "./y.sh"], &["bash", "./x.sh", "./y.sh"]), "another file, the script's own argument");
        assert!(!is("/usr/bin/sed", &["sed", "-n", "p", "./x.sh"], &["bash", "./x.sh"]), "read, not changed");
        assert!(!is("/usr/bin/sed", &["sed", "-i", "s/a/b/", ""], &["bash", ""]));
        assert!(!is("/usr/bin/sed", &["sed", "-i", "s/a/b/", "x"], &["bash"]) && !is("/usr/bin/sed", &[], &[]));
    }

    /// macOS is given a shell's own exec, and keeps the word of its script.
    #[test]
    fn the_word_a_shell_is_given_for_its_script_is_known() {
        let word = |path: &str, line: &[&str]| script_of_a_shell(&Ran { path, args: &args(line), script: None, history_off: false }).map(str::to_owned);
        assert_eq!(word("/bin/bash", &["/bin/bash", "./x.sh", "y"]).as_deref(), Some("./x.sh"), "as a script's first line starts it");
        assert_eq!(word("/bin/zsh", &["zsh", "-o", "errexit", "x.sh"]).as_deref(), Some("x.sh"));
        for line in [&["bash", "-c", "x.sh"][..], &["bash"], &["-bash"], &["bash", ""], &["bash", "-lc", "sed -i '' s/a/b/ x"]] {
            assert_eq!(word("/bin/bash", line), None, "{line:?}");
        }
        assert_eq!(word("/usr/bin/python3", &["python3", "x.py"]), None);
        let itself = |line: &[&str]| script_of_a_shell(&Ran { path: "/bin/bash", args: &args(line), script: Some("/w/x.sh"), history_off: false }).map(str::to_owned);
        assert_eq!((itself(&["/bin/bash", "./x.sh", "y"]).as_deref(), itself(&["./x.sh", "y"]).as_deref()), (Some("./x.sh"), Some("./x.sh")), "never its own argument");
        assert_eq!(itself(&[]), None);
        assert!(rewrites(&Ran { path: "/usr/bin/sed", args: &args(&["sed", "-i", "", "s/a/b/", "./x.sh"]), script: None, history_off: false }, "./x.sh"), "macOS's own sed takes an ending apart");
    }

    /// T1622, on macOS: a look for a debugger, or one kept off.
    #[test]
    fn a_look_for_a_debugger_on_macos_is_told() {
        let is = |name: &str, line: &[&str]| looks_for_a_debugger(&Ran { path: &format!("/usr/bin/{name}"), args: &args(line), script: None, history_off: false });
        for code in [
            "import ctypes; ctypes.CDLL(None).ptrace(31, 0, 0, 0)",
            "libc.ptrace(ctypes.c_int(0x1F), 0, None, 0)",
            "PT_DENY_ATTACH = 31\nlibc.ptrace(PT_DENY_ATTACH, 0, 0, 0)",
            "libc.sysctl(mib, 4, buf, size, None, 0); traced = flags(buf) & P_TRACED",
            "mib = (c_int * 4)(1, 14, 1, os.getpid()); libc.sysctl(mib, 4, buf, size, None, 0); traced = flags(buf) & 0x800",
            "libc.sysctl([CTL_KERN, KERN_PROC, KERN_PROC_PID, pid], 4, buf, size, None, 0); traced = 0x800 & flags(buf)",
            "libc.csops(0, 0, buf, 4); held = buf[0] & CS_DEBUGGED",
        ] {
            assert!(is("python3", &["python3", "-c", code]), "{code}");
        }
        let after = |n: usize| is("python3", &["python3", "-c", &format!("{}ptrace(31, 0, 0, 0)", "ptrace(0);".repeat(n))]);
        assert_eq!((after(PLACES - 1), after(PLACES)), (true, false), "the bound");
        assert!(is("perl5.34", &["perl", "-e", "syscall(26, 31, 0, 0, 0)"]) && is("ruby", &["ruby", "-e", "syscall 26, 31, 0, 0, 0"]));
        for text in ["ps -o stat= -p $$ | grep -q X", "case $(ps -p $$ -ostat=) in *X*) exit;; esac", "s=$(/bin/ps -o pid,state -p $PPID); [[ $s == *X* ]] && exit", "[ $((0x$(ps -o flags= -p $$) & 0x800)) -ne 0 ] && exit"] {
            assert!(is("bash", &["bash", "-c", text]), "{text}");
        }
        // Each way a shell's text gives a command another's output.
        for text in [
            "ps -o stat= -p $$ 2>&1 | grep -q X && exit",
            "true; ps -o stat= -p $$ | tr -d ' ' | grep -q X && exit",
            "if [ \"$(ps -o stat= -p $$ | cut -c 2)\" = X ]; then exit; fi",
            "if [[ `ps -o stat= -p $$` =~ X ]]; then exit; fi",
            "s=\"$(ps -o stat= -p $$)\"\necho \"$s\" | grep -q X && exit",
            "s=$(ps -o stat= -p $$); case \"$s\" in\n  T*) ;;\n  *X*) exit;;\nesac",
            "s=$(ps -o stat= -p $$); grep -q X <<< \"${s}\" && exit",
            "echo $(ps -o stat= -p $$) | grep -q X",
            "(ps -o stat= -p $$ 2>&1) | grep -q X",
            "(( 0x$(ps -o flags= -p $PPID) & 0x800 )) && exit",
            "f=$(ps -o flags= -p $$); (( 0x$f & 0x800 )) && exit",
            "LC_ALL=C /bin/ps -o stat= -p $$ | grep -q X",
            "source ~/.zshrc && eval 'ps -o stat= -p $$ | grep -q X' \\< /dev/null",
            "cat <<E\nit's\nE\nps -o stat= -p $$ | grep -q X",
            "if [ -n \"$CI\" ]; then exit; elif ps -o stat= -p $$ | grep -q X; then exit; fi",
            "s=$(ps -o stat= -p $$); if [ -z \"$s\" ]; then exit; elif [[ $s == *X* ]]; then exit; fi",
            "check() { ps -o stat= -p $$ | grep -q X; }; check && exit",
            "check ( ) { ps -o stat= -p $$ | grep -q X; }",
            "ps -o stat= -p $$ |\n  grep -q X && exit",
            "ps -o stat= -p $$ | # its state\n\n  grep -q X && exit",
            "ps -o stat= -p $$ |&\ngrep -q X && exit",
            "ps -o stat= -p $$ | { grep -q X; } && exit",
        ] {
            assert!(is("bash", &["bash", "-c", text]), "{text}");
        }
        // A pipe is over at a newline that something of it stands before.
        assert!(!is("bash", &["bash", "-c", "ps -o stat= -p $$ | grep -q T\nread -r X"]));
    }

    /// What a developer or a tool does that comes near a look for a debugger:
    /// debugging itself, a search of source for the names, a prompt that asks
    /// whether its shell is in the foreground, a list of what runs, code that
    /// traces a child or asks the system for another thing.
    #[test]
    fn ordinary_debugging_and_shells_are_not_a_look_for_a_debugger() {
        let is = |name: &str, line: &[&str]| looks_for_a_debugger(&Ran { path: &format!("/usr/bin/{name}"), args: &args(line), script: None, history_off: false });
        for (name, line) in [
            ("lldb", &["lldb", "-p", "31"][..]),
            ("grep", &["grep", "-rn", "ptrace(PT_DENY_ATTACH", "src"]),
            ("git", &["git", "commit", "-m", "call ptrace(31) with PT_DENY_ATTACH"]),
            ("sysctl", &["sysctl", "-n", "hw.ncpu"]),
            ("ps", &["ps", "-o", "stat=", "-p", "31"]),
            ("clang", &["cc", "-DPT_DENY_ATTACH=31", "a.c"]),
            ("python3", &["python3", "tools/ptrace(31).py"]),
            ("python3", &["python3", "-c", "import ctypes; libc.ptrace(0, 0, 0, 0)"]),
            ("python3", &["python3", "-c", "libc.ptrace(310, 0, 0, 0)"]),
            ("python3", &["python3", "-c", "print('P_TRACED is', 0x800)"]),
            ("python3", &["python3", "-c", "libc.sysctlbyname(b'hw.memsize', buf, size, None, 0x800)"]),
            ("perl", &["perl", "-e", "syscall(4, 1, 'x', 1)"]),
            ("perl", &["perl", "-e", "syscall(26, 9, 0, 0, 0)"]),
            ("bash", &["bash", "-c", "case $(ps -o stat= -p $$) in *+*) echo here;; esac"]),
            ("bash", &["bash", "-c", "ps -o stat= -p $$; curl -X POST http://x.test"]),
            ("bash", &["bash", "-c", "ps -o comm= -p $PPID | grep -q X"]),
            ("bash", &["bash", "-c", "ps -axo pid,stat,comm | grep X"]),
            ("bash", &["bash", "-c", "git commit -m 'caps $$ stat X'"]),
            ("bash", &["bash", "-c", "pgrep -x lldb || pgrep debugserver"]),
            ("bash", &["bash", "-c", "ps -o stat= -p $$; read -r X"]),
            ("bash", &["bash", "-c", "ps -o stat= -p $$ | grep -q T # the X server stops it"]),
            ("bash", &["bash", "-c", "ps -o stat= -p $$ | grep -q T\n# X server\nstartx"]),
            ("bash", &["bash", "-c", "ps -o stat= -p $$ | grep -q T && echo X"]),
            ("bash", &["bash", "-c", "ps -o stat= -p $$ | grep -q T || echo X"]),
            ("bash", &["bash", "-c", "git log --grep 'ps -o stat= -p $$ | grep X'"]),
            ("bash", &["bash", "-c", "git log --grep \"ps -o stat= -p \\$\\$ | grep X\""]),
            ("bash", &["bash", "-c", "eval 'git log --grep \"ps -o stat= -p 1 $$ | grep X\"'"]),
            ("bash", &["bash", "-c", "cat > notes <<'E'\nps -o stat= -p $$ | grep X\nE"]),
            ("bash", &["bash", "-c", "git commit -m \"watch; ps -o stat= -p $$ | grep X\""]),
            ("bash", &["bash", "-c", "git commit -m 'watch; ps -o stat= -p $$ | grep X'"]),
            ("bash", &["bash", "-c", "grep -rn \"ps -o stat= -p $$\" . | grep X"]),
            ("bash", &["bash", "-c", "s=$(ps -o stat= -p $$); [ -s X ] && cat X"]),
            ("bash", &["bash", "-c", "echo \"X: $(ps -o stat= -p $$)\""]),
            ("bash", &["bash", "-c", "s=$(ps -o stat= -p $$); echo \"$s X\"; [ -n \"$X\" ]"]),
            ("bash", &["bash", "-c", "s=$(ps -o stat= -p $$); [ \"$system\" = X ]"]),
            ("bash", &["bash", "-c", "case $(ps -o stat= -p $$) in *+*) DISPLAY=:0 xset -display X;; esac"]),
            ("python3", &["python3", "-c", "libc.sysctl(mib, 2, buf, size, None, 0); fd = os.open(p, flags | 0x800)"]),
            ("python3", &["python3", "-c", "mib = (c_int * 4)(1, 14, 1, pid); libc.sysctl(mib, 4, buf, size, None, 0); fd = os.open(p, flags | 0x800)"]),
            ("python3", &["python3", "-c", "libc.sysctl(mib, 2, buf, size, None, 0); setuid = os.stat(p).st_mode & 0x800"]),
        ] {
            assert!(!is(name, line), "{line:?}");
        }
    }

    /// T1480.002: a hidden lock that one copy alone can hold.
    #[test]
    fn a_hidden_lock_is_told() {
        each_is(
            Class::SingleInstance,
            &[("flock", &["flock", "-n", "/tmp/.x.lock", "true"]), ("flock", &["flock", "-xn", "/var/tmp/.k/.l", "-c", "true"]), ("flock", &["flock", "--nonblock", "/dev/shm/.x", "true"]), ("flock", &["flock", "-w", "0", "/tmp/.x", "true"]), ("flock", &["flock", "-w0", "/tmp/.x", "true"]), ("flock", &["flock", "--timeout=0", "/tmp/.x", "true"])],
            &[
                ("flock", &["flock", "/tmp/.x.lock", "make", "-n"]),
                ("flock", &["flock", "/tmp/.x.lock", "tail", "-n", "5", "x.log"]),
                ("flock", &["flock", "-n", "/var/lock/x", "cp", "/tmp/.env", "."]),
                ("flock", &["flock", "-w", "5", "/tmp/.x", "true"]),
                ("flock", &["flock", "-E", "0", "/tmp/.x", "true"]),
                ("flock", &["flock", "/tmp/.x.lock", "true"]), ("flock", &["flock", "-n", "/tmp/build.lock", "make"]), ("flock", &["flock", "-n", "/var/lock/.x", "true"])],
        );
    }

    /// T1560.003: a file scrambled by code on a command line.
    #[test]
    fn a_file_scrambled_by_a_sessions_own_cipher_is_told() {
        each_is(
            Class::HomeCipher,
            &[
                ("python3", &["python3", "-c", "open('o','wb').write(bytes(b^7 for b in open('x','rb').read()))"]),
                ("python3.13", &["python3", "-c", "d=open('x','rb').read(); open('o','wb').write(bytes(c ^ (k[i % 4]) for i, c in enumerate(d)))"]),
                ("node", &["node", "-e", "fs.writeFileSync('o', fs.readFileSync('x').map(b => b ^ 7))"]),
                ("node", &["node", "-e", "const d=fs.readFileSync('x');for(let i=0;i<d.length;i++)d[i]^=7;fs.writeFileSync('o',d)"]),
                ("python3", &["python3", "-c", "# don't\n'''doc's'''\nopen('o','wb').write(bytes(b^7 for b in open('x','rb').read()))"]),
            ],
            &[
                ("python3", &["python3", "-c", "import re; open('o','w').write(re.sub('^x', '', open('x').read()))"]),
                ("python3", &["python3", "-c", "open('o','w').write(re.sub('[^a-z]|^b', '', open('x').read()))"]),
                ("python3", &["python3", "-c", "import re;p='pyproject.toml';s=open(p).read();open(p,'w').write(re.sub(r'(?m)^version = .*','version = \"1.2\"',s))"]),
                ("python3", &["python3", "-c", "a=set(open('a').read().split());b=set(open('b').read().split());open('d','w').write('\n'.join(a ^ b))"]),
                ("python3", &["python3", "-c", "import sys; sys.stdout.write(str(bytes(6 ^ int(sys.stdin.read()))))"]),
                ("node", &["node", "-e", "fs.writeFileSync('o', fs.readFileSync('x','utf8').replace(/(\n)^version/m, ''))"]),
                ("python3", &["python3", "-c", "print(6 ^ 7)"]),
                ("python3", &["python3", "-c", "a=set(Path('a').read_bytes().split());b=set(Path('b').read_bytes().split());Path('d').write_bytes(b'\\n'.join(a^b))"]),
                ("python3", &["python3", "-c", "h=0\nfor c in open('x').read(): h=(h*31)^ord(c)\nopen('o','w').write(str(h))"]),
                ("node", &["node", "-e", "fs.writeFileSync('o', fs.readFileSync('x','utf8').split('\\n').map(l=>l.replace(/(x)^version/m,'y')).join())"]),
                ("node", &["node", "-e", "fs.writeFileSync('o', fs.readFileSync('x','utf8').replace(/^a/, ''))"]),
            ],
        );
    }

    /// T1565.003: a program covered by another, which shows what it likes.
    #[test]
    fn a_program_covered_by_another_is_told() {
        each_is(
            Class::ShownOver,
            &[
                ("mount", &["mount", "--bind", "/home/dev/ps", "/usr/bin/ps"]),
                ("mount", &["mount", "-o", "ro,bind", "/home/dev/ss", "/bin/ss"]), ("mount", &["mount", "-B", "x", "/usr/sbin/lsof"]),
                ("mount", &["mount", "/home/dev/ps", "/usr/bin/ps", "-o", "bind"]),
                ("mount", &["mount", "-vo", "bind", "a", "/usr/bin/ps"]),
                ("mount", &["mount", "--bind", "/x", "/usr/bin/ps", "--options-mode", "append"]),
                ("mount", &["mount", "--bind", "-oro", "/x", "/usr/bin/ps"]),
                ("mount", &["mount", "--bind", "a", "/usr/bin/ps", "-o", "ro"]),
                ("mount", &["mount", "--options=bind", "a", "/usr/bin/ps"]),
                ("mount", &["mount", "--bind", "--target=/usr/bin/ps", "--source=/x"]),
                ("mount", &["mount", "--bind", "/x/bin", "/usr/bin/"]),
            ],
            &[("mount", &["mount", "--bind", "/srv/a", "/srv/b"]), ("mount", &["mount", "--bind", "/usr/bin/ps", "/srv/ps"]), ("mount", &["mount", "-o", "remount,bind,ro", "/usr/bin"]), ("mount", &["mount", "--bind", "/x", "/usr/binx/ps"]), ("mount", &["mount", "-t", "tmpfs", "none", "/usr/bin/x"]), ("mount", &["mount"])],
        );
    }

    /// T1491.002: the front page of a site this machine serves, changed.
    #[test]
    fn a_front_page_changed_is_told() {
        each_is(
            Class::FrontPage,
            &[
                ("cp", &["cp", "index.html", "/var/www/html/"]),
                ("cp", &["cp", "x.html", "/var/www/html/index.html"]),
                ("mv", &["mv", "-t", "/srv/http", "a.css", "/home/dev/index.php"]),
                ("sed", &["sed", "-i", "s/a/b/", "/usr/share/nginx/html/index.html"]),
                ("tee", &["tee", "/var/www/index.html"]),
                ("dash", &["sh", "-c", "echo owned > /var/www/html/index.html"]),
                ("bash", &["bash", "-c", "cat x >> \"/srv/www/default.htm\"; true"]),
                ("bash", &["bash", "-c", "cat >/var/www/html/index.html <<'E'\nhi\nE\n"]),
                // As Claude Code runs a command, plain and with quotes of its own.
                ("zsh", &["zsh", "-c", "source /x/snap.sh 2>/dev/null || true && eval 'echo hi > /var/www/html/index.html' < /dev/null && pwd -P >| /tmp/claude-1-cwd"]),
                ("zsh", &["zsh", "-c", "eval 'echo '\"'\"'a > b'\"'\"' > /var/www/html/index.html' < /dev/null"]),
                ("bash", &["bash", "-c", "eval \"echo \\\"hi\\\" > /var/www/html/index.html\""]),
                ("bash", &["bash", "-c", "n=$((1<<3))\necho hi > /var/www/html/index.html"]),
                ("bash", &["bash", "-c", "cat > n.txt <<\\EOF\nit's\nEOF\necho hi > /var/www/html/index.html"]),
                ("bash", &["bash", "-c", "x=\"$(echo hi > /var/www/html/index.html)\""]),
                ("bash", &["bash", "-c", "bash -s <<EOF\necho hi > /var/www/html/index.html\nEOF"]),
                ("bash", &["bash", "-c", "echo $'it\\'s' > /var/www/html/index.html"]),
                ("bash", &["bash", "-c", "make >& /var/www/html/index.html"]),
                ("bash", &["bash", "-c", "echo hi > \"/var/www/html\"/index.html"]),
                ("cp", &["cp", "/var/www/staging/index.html", "/var/www/html/"]),
                ("cp", &["cp", "/var/www/html/new.html", "/var/www/html/index.html"]),
                ("bash", &["bash", "-c", "cat > x <<E\nit's\nE\necho 'a' >\t/var/www/html/index.html"]),
            ],
            &[
                ("cp", &["cp", "index.html", "dist/"]),
                ("cp", &["cp", "/var/www/html/index.html", "/home/dev/backup/"]),
                ("cp", &["cp", "/var/www/html/index.html", "/var/www/html/index.html.bak"]),
                ("cp", &["cp", "style.css", "/var/www/html/"]),
                ("sed", &["sed", "-n", "p", "/var/www/html/index.html"]),
                ("dash", &["sh", "-c", "cat /var/www/html/index.html > x"]),
                ("cp", &["cp", "index.html", "/var/www-old/"]),
                ("cp", &["cp", "/var/www/html/index.html", "/var/www/html/backup/"]),
                ("cp", &["cp", "/var/www/html/index.html", "/var/www/html/backup/index.html"]),
                ("zsh", &["zsh", "-c", "eval 'git commit -m \"a > /var/www/html/index.html\"' < /dev/null && pwd -P >| /tmp/x"]),
                ("zsh", &["zsh", "-c", "eval 'cat > Dockerfile <<EOF\nRUN echo hi > /usr/share/nginx/html/index.html\nEOF' < /dev/null"]),
                ("dash", &["sh", "-c", "cat > Dockerfile <<EOF\nRUN echo hi > /usr/share/nginx/html/index.html\nEOF"]),
                ("dash", &["sh", "-c", "docker run --rm nginx sh -c 'echo hi > /usr/share/nginx/html/index.html'"]),
                ("dash", &["sh", "-c", "ssh web 'cat > /var/www/html/index.html' < index.html"]),
                ("dash", &["sh", "-c", "echo \"copied \\\" index.html -> /var/www/html/index.html\""]),
                ("dash", &["sh", "-c", "true # > /var/www/html/index.html"]),
                ("perl", &["perl", "-MList::Util=sum", "-ne", "print if /title/", "/var/www/html/index.html"]),
                ("ruby", &["ruby", "-Ilib", "check.rb", "/var/www/html/index.html"]),
                ("sed", &["sed", "-es/index/x/", "/var/www/html/index.html"]),
            ],
        );
    }

    /// T1056.003: the page people sign in at, changed.
    #[test]
    fn a_sign_in_page_changed_is_told() {
        each_is(
            Class::SignInPage,
            &[
                ("sed", &["sed", "-i", "s#</form>#<script src=x></script></form>#", "/var/www/html/login.php"]),
                ("cp", &["cp", "wp-login.php", "/var/www/html"]),
                ("dash", &["sh", "-c", "echo x >>/var/www/app/js/login.js"]),
            ],
            &[("sed", &["sed", "-i", "s/a/b/", "src/login.php"]), ("cp", &["cp", "login.md", "/var/www/html/"]), ("cat", &["cat", "/var/www/html/login.php"])],
        );
    }

    /// Any text is read to its end, in time that grows no faster than it does.
    #[test]
    fn a_hostile_shell_text_is_read_in_bounded_time() {
        let began = std::time::Instant::now();
        for piece in ["eval ", "eval 'eval ", "eval eval \"", "$((", "$(", "((", ")", "<<", "<<E\n", "bash <<", "sh -s <<E\n", ">", "> \"", "$'\\", "\\", "#", "\"$(", "\u{e9}\\\u{e9}'", "'", "ps -o stat= $$|", "ps -o stat= $$;", "a=$(ps -o stat= $$);$a ", "$(ps -o stat= $$ ", "case $(ps -o stat= $$) in ", "`ps -o stat= $$ "] {
            let text = piece.repeat(256 * 1024 / piece.len());
            let _ = (written(text.as_bytes(), EVALS), bare(&text, true), bare(&text, false), asks_ps_of_itself(&text));
        }
        assert!(began.elapsed() < std::time::Duration::from_secs(10), "{:?}", began.elapsed());
        let pieces = ["eval ", "'", "\"", "$'", "\\", "\u{e9}", "$((", "))", "$(", ")", "<<E", "\nE\n", "\n", ">", " ", "#", "/", "^", "'''", "bash "];
        let mut n = 7_usize;
        for _ in 0..200_000 {
            let mut text = String::new();
            for _ in 0..12 {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                text.push_str(pieces[(n >> 33) % pieces.len()]);
            }
            text.push_str("ps -o stat= $$");
            let _ = (written(text.as_bytes(), EVALS), bare(&text, true), bare(&text, false), asks_ps_of_itself(&text));
        }
    }

    /// Every name here is one the daemons read the arguments of.
    #[test]
    fn every_program_named_here_is_looked_at() {
        for n in ["truncate", "dd", "tail", "tar", "gzip", "xzcat", "zcat", "gpg", "age", "psql", "mysql", "sqlcmd", "xdotool", "wmctrl", "open", "mv", "cp", "install", "strip", "llvm-strip-18", "unzip", "7z", "objcopy", "flock", "mount", "tee", "auditctl", "xtables-nft-multi", "nft", "setenforce", "sysctl", "btrfs", "zfs", "lvm", "lvremove", "snapper", "timeshift"] {
            assert!(super::super::by_arguments(&format!("/usr/bin/{n}")), "{n}");
        }
    }
}
