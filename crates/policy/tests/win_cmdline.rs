//! Windows command lines: the splitting cases the documentation gives, what
//! `cmd` and PowerShell make of a line, a line that is not read whole, and the
//! property that adding to a line never takes away what it was found to carry.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

use policy::win::cmdline::{CMD_SPECIAL, Line, MAX_CHARS, NotWhole, PS_PARAMS, Takes, cmd_commands, cmd_special, powershell, remote, resolve};

fn args(raw: &str) -> Vec<String> {
    Line::parse(raw, true).args
}

fn shell(raw: &str) -> Vec<String> {
    Line::parse(raw, true).shell_args
}

fn v(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

/// The six rows of the table in "Parsing C command-line arguments", each with
/// a program name in front, as the page's own program prints them.
#[test]
fn the_documented_splitting_cases() {
    let rows: [(&str, &[&str]); 6] = [
        (r#""a b c" d e"#, &["a b c", "d", "e"]),
        (r#""ab\"c" "\\" d"#, &[r#"ab"c"#, r"\", "d"]),
        (r#"a\\\b d"e f"g h"#, &[r"a\\\b", "de fg", "h"]),
        (r#"a\\\"b c d"#, &[r#"a\"b"#, "c", "d"]),
        (r#"a\\\\"b c" d e"#, &[r"a\\b c", "d", "e"]),
        (r#"a"b"" c d"#, &[r#"ab" c d"#]),
    ];
    for (input, want) in rows {
        let got = args(&format!("prog {input}"));
        assert_eq!(got[0], "prog");
        assert_eq!(got[1..], v(want)[..], "{input}");
    }
}

/// The page's other rules: the program name's own rule, a quote that never
/// closes, a pair of quotes alone, tabs, and backslashes that stay as they are.
#[test]
fn the_other_rules_of_the_page() {
    assert_eq!(args(r#""C:\Program Files\x.exe" a"#), v(&[r"C:\Program Files\x.exe", "a"]), "the program name may hold quoted white space");
    assert_eq!(args(r#"C:\Program\x.exe a"#), v(&[r"C:\Program\x.exe", "a"]), "its backslashes are not special");
    assert_eq!(args(r#"p "a\b"#), v(&["p", r"a\b"]), "all read so far is the last argument");
    assert_eq!(args(r#"p a "b c"#), v(&["p", "a", "b c"]), "a quote that never closes");
    assert_eq!(args(r#"p "" x"#), v(&["p", "", "x"]), "a pair of quotes is an empty argument");
    assert_eq!(args("p\ta\t\tb"), v(&["p", "a", "b"]), "tabs separate as spaces do");
    assert_eq!(args(r"p a\\b c\"), v(&["p", r"a\\b", r"c\"]), "backslashes not before a quote are themselves");
    assert_eq!(args(""), Vec::<String>::new());
    assert_eq!(args("   "), Vec::<String>::new());
    assert_eq!(args(r#"p "a b"c"#), v(&["p", "a bc"]), "quoted and unquoted parts are one argument");
    assert_eq!(args(r#"p a"" b"#), v(&["p", "a", "b"]), "a pair of quotes outside quotes is nothing");
    // The program name's quote rule also joins a part after the closing quote.
    assert_eq!(args(r#""a b"c d"#), v(&["a bc", "d"]));
}

/// `CommandLineToArgvW` reads a first argument of nothing where the line starts
/// with white space; its documented rules have no pair of quotes inside quotes.
/// The two readings are both kept, since a program may use either.
#[test]
fn the_shell_reading_differs_where_its_page_says() {
    assert_eq!(args("  p a"), v(&["p", "a"]));
    assert_eq!(shell("  p a"), v(&["", "p", "a"]), "a first argument of nothing");
    assert_eq!(shell("p a   "), v(&["p", "a"]), "white space at the end is ignored");
    for (input, want) in [(r#"p "ab\"c" "\\" d"#, v(&["p", r#"ab"c"#, r"\", "d"])), (r#"p a\\\"b c"#, v(&["p", r#"a\"b"#, "c"]))] {
        assert_eq!(shell(input), want, "the backslash rules are the same");
    }
    let line = Line::parse(r#"p a"b"" c d"#, true);
    assert_eq!(line.args, v(&["p", r#"ab" c d"#]));
    assert_eq!(line.shell_args, v(&["p", "ab c d"]), "no doubled quote in the documented shell rules");
    assert!(line.mentions("ab\" c d") && line.mentions("ab c d"), "a question is asked of both");
}

/// A word is found by its start, in any case, in any reading; a switch by its
/// name with any prefix; and never the program's own name.
#[test]
fn a_verb_or_switch_is_found_by_its_start_in_any_case() {
    let line = Line::parse(r#"C:\Windows\System32\SchTasks.exe /Create /TN "x y" /sc:daily"#, true);
    assert!(line.mentions("/create") && line.mentions("/CREATE") && line.mentions("/tn") && line.mentions("/sc"));
    assert!(line.has_switch("create") && line.has_switch("sc") && !line.has_switch("delete"));
    assert!(!line.mentions("c:\\windows") && !line.mentions("schtasks"), "the program is not an argument");
    let dash = Line::parse("p -Verb --Long", true);
    assert!(dash.has_switch("verb") && dash.has_switch("long") && !dash.has_switch("short"));
    assert!(Line::parse("p /createx", true).has_switch("create"), "by its start, so a word added to it loses nothing");
    assert!(Line::parse(r#"p "/create x""#, true).has_switch("create"), "quoted, by the C runtime");
    assert!(Line::parse(r#"p /cre"ate""#, true).has_switch("create"), "split by quotes, by the C runtime");
}

/// A line that cannot be taken as whole is not: cut by the sensor, longer than
/// a command line can be, a null in it, or an argument that is a file of them.
#[test]
fn a_line_is_not_whole_where_arguments_may_be_missing() {
    assert!(Line::parse("p /c x", true).whole());
    assert_eq!(Line::parse("p /c x", false).not_whole, Some(NotWhole::Cut));
    // An `@file` is a question for the caller, who knows whether the program reads one.
    for line in ["p @args.rsp", r#"p "@args.rsp""#, r"p /p:x @C:\args.rsp /q", "p -Command @{a=1}", "p @types/node"] {
        let l = Line::parse(line, true);
        assert!(l.whole() && l.names_response_file(), "{line}");
    }
    assert!(!Line::parse("p a@b @", true).names_response_file(), "an at sign that names no file");
    assert!(!Line::parse("p -d@x", true).names_response_file());
    assert_eq!(Line::parse("p a\0b", true).not_whole, Some(NotWhole::Null));
    let long = format!("p {}", "a".repeat(MAX_CHARS));
    let line = Line::parse(&long, true);
    assert_eq!(line.not_whole, Some(NotWhole::TooLong));
    assert!(line.raw.encode_utf16().count() <= MAX_CHARS, "work is bounded by the longest line there is");
    let exact = format!("p {}", "a".repeat(MAX_CHARS - 2));
    assert!(Line::parse(&exact, true).whole(), "the longest line itself is whole");
    let wide = format!("p {}", "\u{1f600}".repeat(MAX_CHARS));
    let line = Line::parse(&wide, true);
    assert_eq!(line.not_whole, Some(NotWhole::TooLong));
    assert!(line.raw.encode_utf16().count() <= MAX_CHARS, "counted in UTF-16 units");
    // The sensor's word comes first, then the rest.
    assert_eq!(Line::parse("p @x", false).not_whole, Some(NotWhole::Cut));
}

/// What `cmd` runs from `/c` and `/k`, and what it reads as more than itself.
#[test]
fn what_cmd_runs_and_which_characters_it_reads() {
    let one = |raw: &str| cmd_commands(raw).unwrap_or_default();
    assert_eq!(one(r"cmd.exe /d /s /c echo hi"), vec!["echo hi".to_owned()]);
    assert_eq!(one(r"C:\Windows\System32\cmd.exe /D /S /C echo hi"), vec!["echo hi".to_owned()], "in any case");
    assert_eq!(one("cmd /k dir"), vec!["dir".to_owned()]);
    assert_eq!(one("cmd /d/s/c dir"), vec!["dir".to_owned()], "switches run together");
    assert_eq!(one(r#"cmd /c "a b" c"#), vec![r#""a b" c"#.to_owned(), r#"a b c"#.to_owned()], "both readings of the quotes");
    assert_eq!(one(r#"cmd /s /c "reg save x y""#), vec![r#""reg save x y""#.to_owned(), "reg save x y".to_owned()]);
    assert_eq!(cmd_commands("cmd /q /e:on"), None, "no command given");
    assert_eq!(cmd_commands(r#""C:/c/cmd.exe" /q"#), None, "a /c in the program's own name is not a switch");
    assert_eq!(cmd_commands("cmd"), None);
    assert_eq!(cmd_commands(""), None);
    assert_eq!(one("cmd /c"), vec![String::new()], "the switch with nothing after it");
    for c in CMD_SPECIAL {
        assert!(cmd_special(&format!("a{c}b")), "{c}");
    }
    assert!(!cmd_special("echo hi there") && !cmd_special(r#""a b""#));
}

/// What a line gives PowerShell as its four flags, in the order command, encoded, file, stdin.
fn flags(raw: &str) -> (bool, bool, bool, bool) {
    let p = powershell(&Line::parse(raw, true).args);
    (p.command, p.encoded, p.file, p.stdin)
}

fn text(raw: &str) -> Option<String> {
    powershell(&Line::parse(raw, true).args).text
}

const NONE: (bool, bool, bool, bool) = (false, false, false, false);
const COMMAND: (bool, bool, bool, bool) = (true, false, false, false);
const ENCODED: (bool, bool, bool, bool) = (false, true, false, false);
const FILE: (bool, bool, bool, bool) = (false, false, true, false);

/// PowerShell's parameters: the long names, the short forms the pages name, a name shortened to
/// any start of it, the characters that start one, and the first word that is no parameter.
#[test]
fn what_a_line_gives_powershell() {
    assert_eq!(flags("powershell"), NONE);
    assert_eq!(flags("powershell -NoProfile -NoLogo"), NONE);
    assert_eq!(flags("powershell -NoProfile -Command Get-Date"), COMMAND);
    assert_eq!(flags(r#"powershell -c "Get-Date""#), COMMAND);
    assert_eq!(flags("powershell /command Get-Date"), COMMAND, "a slash, as cmd accepts");
    assert_eq!(flags("powershell -File x.ps1 -Arg 1"), FILE);
    assert_eq!(flags("powershell -f x.ps1"), FILE);
    assert_eq!(flags("powershell -ExecutionPolicy Bypass -File x.ps1"), FILE, "a value is not a word");
    assert_eq!(flags("powershell -ep:Bypass -File x.ps1"), FILE);
    for name in ["-EncodedCommand", "-encodedcommand", "-enc", "-ec", "-e", "-en", "-encodedc", "/enc", "-ENC", "\u{2013}enc", "\u{2014}e", "\u{2015}ec"] {
        assert_eq!(flags(&format!("powershell {name} SQBlAFgA")), ENCODED, "{name}");
    }
    assert_eq!(flags("powershell -Command -"), (true, false, false, true));
    assert_eq!(flags("powershell -"), (false, false, false, true));
    assert_eq!(flags("powershell -File -"), (false, false, true, true));
    assert_eq!(flags("powershell Get-Process"), COMMAND, "a first word that is no parameter is a command");
    assert_eq!(flags("powershell -NoProfile Get-Process"), COMMAND);
    assert_eq!(flags("powershell -w hidden -nop -noni -Version 2.0 -c x"), COMMAND);
    assert_eq!(flags("powershell -e"), ENCODED, "-e could be a name that starts with e");
    assert_eq!(flags(r#"powershell "-Command Get-Date""#), COMMAND, "quotes made the name and its value one word");
    assert_eq!(flags("pwsh -cwa x"), COMMAND);
    assert_eq!(flags(r"pwsh C:\x\evil.ps1"), (true, false, true, false), "a first word that names a script is a script run");
    assert_eq!(flags(r"powershell .\evil.PS1"), (true, false, true, false));
    assert_eq!(flags(r#"powershell "C:\x y\evil.psm1""#), (true, false, true, false));
    assert_eq!(flags(r"powershell -Command C:\src\build.cmd"), COMMAND, "a command file is a program the process observer judges, not a script run here");
    for script in [r"C:\x\a.ps1", r"C:\x\a.PSM1", r"C:\x\a.psd1", r#""C:\x y\a.psd1""#, r"C:\x\a.ps1.", "a.ps1"] {
        assert_eq!(flags(&format!("pwsh {script}")), (true, false, true, false), "{script}");
    }
    for no in [r"C:\x\a.ps1x", r"C:\x\a.ps", "a.psd", "ps1", "build.ps2"] {
        assert_eq!(flags(&format!("pwsh {no}")), COMMAND, "{no}");
    }
}

/// A parameter that takes a value does not end the reading with its value, whatever the value
/// is called: every parameter of the tables that takes one hides nothing placed after it.
#[test]
fn a_value_is_not_taken_for_the_command() {
    for p in PS_PARAMS.iter().filter(|p| p.takes == Takes::Value) {
        for dash in ["-", "/"] {
            for hidden in ["-EncodedCommand SQBlAFgA", "-e SQBlAFgA"] {
                assert_eq!(flags(&format!("powershell {dash}{} value {hidden}", p.name)), ENCODED, "{} {hidden}", p.name);
            }
            assert_eq!(flags(&format!("pwsh {dash}{} value -File evil.ps1", p.name)), if p.encoded { (false, true, true, false) } else { FILE }, "{}", p.name);
            assert_eq!(flags(&format!("pwsh {dash}{}:value -File evil.ps1", p.name)), if p.encoded { (false, true, true, false) } else { FILE }, "{} with its value attached", p.name);
        }
    }
    // Each of these parameters in front of a switch that matters.
    for line in [
        "powershell -ConfigurationName x -EncodedCommand SQBlAFgA",
        "pwsh -CustomPipeName p -e SQBlAFgA",
        "pwsh -ConfigurationFile c.pssc -e SQBlAFgA",
        "pwsh -SettingsFile s.json -e SQBlAFgA",
        "pwsh -WorkingDirectory C:\\x -e SQBlAFgA",
    ] {
        assert_eq!(flags(line), ENCODED, "{line}");
    }
    assert_eq!(flags("pwsh -SettingsFile s.json -File evil.ps1"), FILE);
}

/// `-i` is `-Interactive` in `pwsh`, a switch, and the start of `-InputFormat` in Windows
/// PowerShell, which takes a value; `-v` and `-s` likewise: each is read both ways, so a
/// word after it is a value in one reading and a parameter in the other.
#[test]
fn an_ambiguous_parameter_is_read_both_ways() {
    assert_eq!(flags("pwsh -Interactive -e SQBlAFgA"), ENCODED, "its full name is a switch");
    // A word after it is its value in one reading, so what follows that is a command; and it is not in the other.
    for line in ["pwsh -i -e SQBlAFgA", "pwsh -NoProfile -i -EncodedCommand SQBlAFgA", "pwsh -v -e SQBlAFgA", "pwsh -s -e SQBlAFgA", "pwsh -i x -e SQBlAFgA", "pwsh -s x -e SQBlAFgA", "pwsh -Version 7 -e SQBlAFgA"] {
        assert_eq!(flags(line), (true, true, false, false), "{line}");
    }
    let names = |w: &str| resolve(w).iter().map(|p| p.name).collect::<Vec<_>>();
    assert_eq!(names("i"), ["inputformat", "interactive"]);
    assert_eq!(names("s"), ["settingsfile", "sshservermode", "sta"]);
    assert_eq!(names("version"), ["version"], "a full name is that parameter alone");
    assert_eq!(names("noprofile"), ["noprofile"]);
    assert_eq!(names("no"), ["noexit", "nologo", "noninteractive", "noprofile", "noprofileloadtime"]);
    assert_eq!(names("?"), ["help"]);
    // A short form the pages name is that parameter, though other names start with it.
    assert_eq!(names("c"), ["command"]);
    assert_eq!(names("e"), ["encodedcommand"]);
    assert_eq!(names("w"), ["windowstyle"]);
    assert_eq!(names("f"), ["file"]);
    assert_eq!(names("co"), ["command", "commandwithargs", "configurationfile", "configurationname"], "a start that is no short form is every name it starts");
    assert_eq!(names("xyz"), Vec::<&str>::new());
    assert_eq!(names(""), Vec::<&str>::new());
}

/// Every start of every parameter's name resolves to it, in any case; a start that only one name has
/// resolves to that name alone, and a start that two or more have does not resolve to one; and every
/// short form the pages name resolves to its parameter.
#[test]
fn every_start_of_every_parameter_resolves() {
    let mut unique = 0;
    let mut shared = 0;
    for p in PS_PARAMS {
        for end in 1..=p.name.len() {
            let start = &p.name[..end];
            // A full name is that parameter alone, though it starts another's.
            if PS_PARAMS.iter().any(|q| q.name == start && q.name != p.name) {
                continue;
            }
            // A short form the pages name is its parameter's, though other names start with it.
            if PS_PARAMS.iter().any(|q| q.name != p.name && q.short.contains(&start)) {
                continue;
            }
            for form in [start.to_owned(), start.to_uppercase()] {
                let found = resolve(&form);
                assert!(found.iter().any(|f| f.name == p.name), "{form} is not {}", p.name);
                let owners = PS_PARAMS.iter().filter(|q| q.name.starts_with(start)).count();
                if owners == 1 && !PS_PARAMS.iter().any(|q| q.short.contains(&start)) {
                    assert_eq!(found.len(), 1, "{form} starts only {}", p.name);
                    unique += 1;
                } else if owners > 1 && start != p.name && !PS_PARAMS.iter().any(|q| q.short.contains(&start)) {
                    assert!(found.len() > 1, "{form} starts {owners} names and was resolved to one");
                    shared += 1;
                }
            }
        }
        for s in p.short {
            assert!(resolve(s).iter().any(|f| f.name == p.name), "{s} is a short form of {}", p.name);
        }
    }
    assert!(unique > 60 && shared > 20, "{unique} unique starts, {shared} shared");
    // The pages' own examples.
    for (short, name) in [("c", "command"), ("cwa", "commandwithargs"), ("config", "configurationname"), ("e", "encodedcommand"), ("ec", "encodedcommand"), ("ex", "executionpolicy"), ("ep", "executionpolicy"), ("f", "file"), ("inp", "inputformat"), ("if", "inputformat"), ("l", "login"), ("noe", "noexit"), ("nol", "nologo"), ("noni", "noninteractive"), ("nop", "noprofile"), ("o", "outputformat"), ("of", "outputformat"), ("settings", "settingsfile"), ("sshs", "sshservermode"), ("v", "version"), ("w", "windowstyle"), ("wd", "workingdirectory"), ("wo", "workingdirectory")] {
        assert!(resolve(short).iter().any(|f| f.name == name), "{short}");
    }
}

/// The command text is what follows the host's parameters, from the earliest place any reading starts it.
#[test]
fn the_command_text_is_what_follows_the_parameters() {
    assert_eq!(text("powershell Stop-Service x").as_deref(), Some("Stop-Service x"));
    assert_eq!(text("powershell -NoProfile -ep bypass Stop-Service x").as_deref(), Some("Stop-Service x"));
    assert_eq!(text(r#"powershell -c "Get-Date; Stop-Service x""#).as_deref(), Some("Get-Date; Stop-Service x"));
    assert_eq!(text("powershell -c:Stop-Service x").as_deref(), Some("Stop-Service x"), "a value after a colon starts the text");
    assert_eq!(text("powershell -com Stop-Service x").as_deref(), Some("Stop-Service x"));
    assert_eq!(text("powershell /c Stop-Service x").as_deref(), Some("Stop-Service x"));
    assert_eq!(text("powershell \u{2013}c Stop-Service x").as_deref(), Some("Stop-Service x"));
    assert_eq!(text("powershell -NoProfile"), None);
    assert_eq!(text("powershell -EncodedCommand SQBlAFgA"), None);
    assert_eq!(text("powershell -File x.ps1 -c Stop-Service"), None, "what follows -File is the script's");
}

/// A URL, or a place on another machine, is told from a place that is not.
#[test]
fn a_remote_place_is_told_from_a_local_one() {
    for yes in [
        "p http://x/y",
        "p HTTPS://x",
        "p /i:http://x/a.sct scrobj.dll",
        r"p \\server\share\a.hta",
        r"p /i:\\server\share\a.sct",
        r#"p "\\server\share\a b.hta""#,
        "p //server/share/a",
        r"p \\?\UNC\server\share\a",
        r"p \\.\unc\server\share\a",
        "p //?/UNC/server/share/a",
        "p ftp://x",
        "p file://server/share/a",
        r"p \\localhost\c$\x",
        r#"p http":/"/x"#,
        "p htt^p://x",
        "p h\"\"ttp://x",
        r"p x=\\s\a",
        r"rundll32 \/host\share\x.dll,E",
        r"rundll32 /\host/share/x.dll,E",
        r"regsvr32 /i:\??\UNC\host\share\x.sct scrobj.dll",
        r"p \\?\GLOBALROOT\Device\Mup\host\share\x.dll",
        r"p \\.\GLOBALROOT\Device\Mup\host\share\x.dll",
        r"p \Device\Mup\host\share\x.dll",
        r"msiexec /i\\host\share\x.msi",
        r"p /i:\\host\share\x.msi",
        r"p \??\unc\host\share\x",
        r"rundll32 \\?\GLOBALROOT\??\UNC\h\s\x.dll,E",
        r"rundll32 \\?\GLOBALROOT\GLOBAL??\UNC\h\s\x.dll,E",
        r"rundll32 \\.\Global\UNC\h\s\x.dll,E",
        r"rundll32 \\?\Global\UNC\h\s\x.dll,E",
        r"rundll32 \??\Global\UNC\h\s\x.dll,E",
        r"p \??\GLOBALROOT\Device\LanmanRedirector\h\s",
        r"msiexec /package\\h\s\x.msi",
        r"msiexec /packagefile\\h\s\x.msi",
        r"p -verylongswitch\\h\s\x",
        r"msbuild x.proj /p:Import=\\h\s\x.targets",
        r"msbuild x.proj /p:A=1;B=\\h\s\x.targets",
        "msbuild x.proj /p:Import=http://h/x.targets /i:http://h/a",
    ] {
        assert!(remote(yes), "{yes}");
        assert!(Line::parse(yes, true).remote(), "{yes}");
    }
    for no in [
        r"p C:\Users\dev\a",
        r"p \\?\C:\Users\dev\a",
        r"p \\.\pipe\name",
        r"p \\.\COM1",
        "p C://x",
        "p a:/b",
        "p //B //E:jscript x.js",
        "p /i /s",
        r"p \\server",
        r"p \\",
        "p ://x",
        r"msbuild C:\\src\\app\\app.proj",
        r"msbuild /p:Dir=C:\\src\\x /t:a",
        r#"p "C:\\src\\x""#,
        r"p -o=D:\\out\\x",
        r"p C:\a\\b",
        r"p /dev\a",
        "p 1://x",
        "p a://x",
        r"p a\\b\c",
        "msbuild x.proj /p:Comment=//a/b",
        "msbuild /p:RepositoryUrl=https://github.com/x/y /t:build",
        "msbuild x.proj -property:PackageProjectUrl=https://x.example/y;Authors=a",
        r#"msbuild "/p:Comment=//a/b" x.proj"#,
        "msbuild x.proj /prop:A=ftp://h/x /rp:B=//c/d",
        r"p \UNC\h\s",
        r"p C:\unc\h\s",
        r"p \\?\C:\global\unc\h\s",
        r"p \Device\HarddiskVolume3\x",
        "",
    ] {
        assert!(!remote(no), "{no}");
    }
}

/// What the path model reads as a share is remote here: for every spelling of a share's prefix in
/// the object manager's names, either separator, any case, and with text added, a line the path model
/// resolves to a share on another machine is one `remote` says is.
#[test]
fn remote_agrees_with_the_path_model() {
    use policy::win::path::{Parsed, Root, parse};
    let prefixes = [
        r"\\",
        r"\\?\UNC\",
        r"\\.\UNC\",
        r"\??\UNC\",
        r"\\?\GLOBALROOT\??\UNC\",
        r"\\?\GLOBALROOT\GLOBAL??\UNC\",
        r"\\.\Global\UNC\",
        r"\\?\Global\UNC\",
        r"\??\Global\UNC\",
        r"\\?\GLOBALROOT\Device\Mup\",
        r"\\.\GLOBALROOT\Device\Mup\",
        r"\Device\Mup\",
        r"\\?\GLOBALROOT\Device\LanmanRedirector\",
        r"\Device\LanmanRedirector\",
        r"\\?\GLOBAL??\UNC\",
        r"\\.\GLOBAL??\UNC\",
        r"\\?\Global\GLOBAL??\UNC\",
        r"\??\GLOBAL??\UNC\",
        r"\\?\GLOBALROOT\GLOBAL??\Global\UNC\",
    ];
    let (mut resolved, mut said) = (0, 0);
    for p in prefixes {
        for sep in ['\\', '/'] {
            for case in 0..3 {
                let spelt = |s: &str| match case {
                    0 => s.to_owned(),
                    1 => s.to_uppercase(),
                    _ => s.to_lowercase(),
                };
                let s = format!("{}host{sep}share{sep}x.dll", spelt(p)).replace('\\', &sep.to_string());
                let unc = match parse(&s) {
                    Parsed::Located(l) => l.each().any(|l| matches!(l.root, Root::Unc { .. })),
                    _ => false,
                };
                if unc {
                    resolved += 1;
                    assert!(remote(&s), "the path model says {s:?} is a share");
                    assert!(remote(&format!("rundll32 {s},Entry")), "{s:?} after a program");
                    assert!(remote(&format!("rundll32 /i:{s} x")), "{s:?} after a switch");
                }
                said += usize::from(remote(&s));
            }
        }
    }
    assert!(resolved >= 40 && said >= resolved, "{resolved} resolved by the path model, {said} said remote");
}

/// To a line, add arguments, or cut it, and it never carries less. Each of
/// what a line is asked, a start of a word, a remote place, `cmd`'s characters,
/// what PowerShell is given, and not being whole, holds for the line and holds
/// for the line with anything after it.
#[test]
fn what_a_line_carries_it_carries_with_arguments_added() {
    let pieces = [
        "/create", "-enc", "-Command", "-File", "http://x/a", r"\\s\share\a", "\"", "\"\"", "\\", "\\\"", " ", "\t", "x", "@r.rsp", "&", "^", "%", "a b", "/c", "-", "/s", "=", ":", "-e",
        "\u{1f600}",
    ];
    let tokens = ["/create", "-enc", "-command", "-file", "/c", "http", "\\\\", "@r"];
    let mut rng = fuzz::Rng::new(0x4c1);
    let line = |rng: &mut fuzz::Rng| -> String { (0..rng.below(9)).map(|_| *rng.pick(&pieces)).collect::<Vec<_>>().join(if rng.chance(2) { " " } else { "" }) };
    for round in 0..4000 {
        let base = format!("prog {}", line(&mut rng));
        let more = line(&mut rng);
        for whole in [true, false] {
            let a = Line::parse(&base, whole);
            // Arguments added: a space, then anything.
            let b = Line::parse(&format!("{base} {more}"), whole);
            let said = format!("{base:?} + {more:?} (round {round})");
            for t in tokens {
                assert!(!a.mentions(t) || b.mentions(t), "{t} lost: {said}");
            }
            assert!(!a.remote() || b.remote(), "remote lost: {said}");
            for w in ["/create", "set", "x", "/?"] {
                assert!(!a.has_word(w) || b.has_word(w), "word {w} lost: {said}");
            }
            for allowed in [&["/enum", "/v"][..], &[][..], &["x", "/?"]] {
                assert!(!b.only_words(allowed) || a.only_words(allowed), "a word that is not allowed was lost: {said}");
            }
            for t in ["register-scheduledtask", "x", "&"] {
                assert!(!a.text_has(t) || b.text_has(t), "text {t} lost: {said}");
            }
            assert!(!a.not_whole.is_some() || b.not_whole.is_some(), "whole again: {said}");
            assert!(!a.names_response_file() || b.names_response_file(), "{said}");
            assert!(!cmd_special(&a.raw) || cmd_special(&b.raw), "{said}");
            let (pa, pb) = (powershell(&a.args), powershell(&b.args));
            assert!(!pa.encoded || pb.encoded, "encoded lost: {said}");
            assert!(!pa.command || pb.command, "command lost: {said}");
            assert!(!pa.file || pb.file, "file lost: {said}");
            assert!(!pa.stdin || pb.stdin, "stdin lost: {said}");
            if let Some(x) = cmd_commands(&a.raw) {
                let y = cmd_commands(&b.raw).unwrap_or_else(|| panic!("cmd's command lost: {said}"));
                assert!(y[0].starts_with(&x[0]), "{said}");
            }
        }
        // Cut: whatever the line, once the sensor says so it is not whole.
        assert_eq!(Line::parse(&base, false).not_whole, Some(NotWhole::Cut), "{base:?}");
    }
}

/// A whole word, the words that are all of a set, and a string anywhere in the
/// text: each in any reading, folded, and none of them the program's own name.
#[test]
fn a_whole_word_the_words_of_a_set_and_the_text() {
    let line = Line::parse(r#"C:\x\Tool.exe "Set" /Enum x"#, true);
    assert!(line.has_word("set") && line.has_word("SET") && line.has_word("/enum") && line.has_word("x"));
    assert!(!line.has_word("se") && !line.has_word("tool.exe"), "whole, and not the program");
    assert!(!line.only_words(&["set", "/enum"]), "x is not one of them");
    assert!(line.only_words(&["set", "/enum", "x"]) && line.only_words(&["SET", "/ENUM", "X", "more"]));
    assert!(Line::parse("tool", true).only_words(&[]), "no words are all of any set");
    assert!(!Line::parse("tool a", true).only_words(&[]));
    assert!(Line::parse(r#"tool "/enum""#, true).only_words(&["/enum"]), "quoted, still the word");
    assert!(!Line::parse(r#"tool "/enum x"#, true).only_words(&["/enum"]), "a quote that never closes makes one word of two");
    assert!(Line::parse("p -Command Register-ScheduledTask x", true).text_has("register-scheduledtask"));
    assert!(!Line::parse("p x", true).text_has("register-scheduledtask"));
}

/// Where a word is a value in one reading and the command in another, each is a text of its own: the
/// command that starts one is a command as the first word of it, with its module and its pattern, and not
/// as a word of the other's.
#[test]
fn each_place_a_reading_starts_the_command_is_a_text() {
    let p = powershell(&Line::parse("pwsh -Version 7 -c Stop-Service x", true).args);
    assert_eq!(p.text.as_deref(), Some("7 -c Stop-Service x"));
    assert_eq!(p.more, ["Stop-Service x"], "-c is -Command, and no start of another name");
    assert!(!p.over);
    let p = powershell(&Line::parse("pwsh -i x -c y", true).args);
    assert_eq!((p.text.as_deref(), p.more.as_slice()), (Some("x -c y"), &["y".to_owned()][..]));
    let p = powershell(&Line::parse("pwsh -c:a -i b c", true).args);
    assert_eq!(p.text.as_deref(), Some("a -i b c"), "a value after a colon starts a text");
    assert!(p.more.is_empty());
    // A switch in front: one place only.
    let p = powershell(&Line::parse("pwsh -NoProfile -c x y", true).args);
    assert_eq!((p.text.as_deref(), p.more.len()), (Some("x y"), 0));
    // More than a bounded number of places is said, and the places made are bounded.
    let many = format!("pwsh {}", "-i x ".repeat(40));
    let p = powershell(&Line::parse(&many, true).args);
    assert!(p.over && p.more.len() < policy::win::cmdline::MAX_STARTS, "{} more", p.more.len());
}
