//! The PowerShell reading, closed over the grammar: for every command and alias the table
//! judges, and every way the host and the language let one be written, the line is judged at
//! least as strictly as the bare command, for a session of every level, and the developer is
//! never judged. The wrappers are the forms of the host's own command line (every spelling of
//! its parameters, after every parameter that takes a value, in a `cmd` line) and of the
//! language (a new line, a separator, a call operator, a bracket, a keyword, a module, a
//! pattern, a string run, a here-string).

use model::{AgentKind, Profile, Verdict};
use policy::Decision;
use policy::win::cmdline::{Line, PS_PARAMS, Takes, cmd_commands, resolve};
use policy::win::psline::resolve_alias;
use policy::win::tools::{self, CHANGING, ELEVATE_NOUNS, IMPAIR_NOUNS, PERSIST_NOUNS, READING, decide_tool, decide_with, ps_all_names};

fn rank(d: &Decision) -> u8 {
    match d.would {
        Verdict::Allow => 0,
        Verdict::Log => 1,
        Verdict::Deny => 2,
    }
}

const KINDS: [AgentKind; 3] = [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote];

/// How a line is judged where it is run: by the program it starts, and for `cmd` by each program
/// its command line starts, the strictest.
fn judge(raw: &str, p: &Profile) -> u8 {
    let line = Line::parse(raw, true);
    let program = line.program().rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    let program = program.strip_suffix(".exe").unwrap_or(&program).to_owned();
    if program == "cmd" {
        return cmd_commands(raw).unwrap_or_default().iter().map(|c| judge(c, p)).max().unwrap_or(0);
    }
    tools::names().into_iter().find(|n| *n == program).map_or(0, |t| rank(&decide_with(p, t, &line)))
}

/// `"` made safe inside a double-quoted argument, as the C runtime reads it back.
fn quote(t: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in t.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            c => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// The statement as the language can be given it, round a command `n` with arguments `a`.
fn statements(n: &str, a: &str) -> Vec<(&'static str, String)> {
    let half = n.len() / 2;
    let mut v = vec![
        ("bare", format!("{n} {a}")),
        ("new line", format!("Get-Date\n{n} {a}")),
        ("carriage return", format!("Get-Date\r\n{n} {a}")),
        ("semicolon", format!("Get-Date; {n} {a}")),
        ("pipe", format!("Get-Date | {n} {a}")),
        ("and", format!("Get-Date && {n} {a}")),
        ("or", format!("Get-Date || {n} {a}")),
        ("call", format!("& {n} {a}")),
        ("dot", format!(". {n} {a}")),
        ("bracket", format!("({n} {a})")),
        ("block", format!("& {{ {n} {a} }}")),
        ("return", format!("return {n} {a}")),
        ("foreach", format!("foreach ($a in {n} {a}) {{}}")),
        ("assignment", format!("$a = {n} {a}")),
        ("try", format!("try {{ {n} {a} }} catch {{}}")),
        ("if", format!("if ($true) {{ {n} {a} }} else {{ Get-Date }}")),
        ("module", format!("ScheduledTasks\\{n} {a}")),
        ("subexpression", format!("echo \"$({n} {a})\"")),
        ("string called", format!("& \"{n}\" {a}")),
        ("joined strings", format!("& ('{}'+'{}') {a}", &n[..half], &n[half..])),
        ("joined strings, double", format!("& (\"{}\" + \"{}\") {a}", &n[..half], &n[half..])),
        ("backtick", format!("{}`{} {a}", &n[..1], &n[1..])),
        ("quote in the name", format!("{}\"{}\" {a}", &n[..half], &n[half..])),
        ("upper case", format!("{} {a}", n.to_uppercase())),
        ("here-string", format!("@'\n{n} {a}\n'@")),
        ("iex", format!("iex \"{n} {a}\"")),
        ("scriptblock", format!("& ([scriptblock]::Create('{n} {a}'))")),
        ("start-process", format!("Start-Process powershell -ArgumentList '-c {n} {a}'")),
        ("comment before", format!("# a note\n{n} {a}")),
        ("smart quotes", format!("& \u{2018}{n}\u{2019} {a}")),
    ];
    if n.len() >= 6 {
        v.push(("pattern", format!("& (gcm {}*) {a}", &n[..n.len() - 1])));
        v.push(("pattern, quoted", format!("& (Get-Command '{}?') {a}", &n[..n.len() - 1])));
        v.push(("a variable ends the name", format!("& \"{}${{v}}\" {a}", &n[..n.len() - 2])));
        v.push(("an expression ends the name", format!("& \"{}$(1)\" {a}", &n[..n.len() - 2])));
    }
    v
}

/// The host's own command line, round the statement `s`.
fn hosts(s: &str) -> Vec<(String, String)> {
    let q = quote(s);
    let mut v: Vec<(String, String)> = vec![
        ("default form".into(), format!("powershell {s}")),
        ("-c".into(), format!("powershell -c {q}")),
        ("-com".into(), format!("powershell -com {q}")),
        ("-comm".into(), format!("powershell -comm {q}")),
        ("-Command".into(), format!("powershell -Command {q}")),
        ("/c".into(), format!("powershell /c {q}")),
        ("/Command".into(), format!("powershell /Command {q}")),
        ("en dash".into(), format!("powershell \u{2013}c {q}")),
        ("em dash".into(), format!("powershell \u{2014}command {q}")),
        ("horizontal bar".into(), format!("powershell \u{2015}c {q}")),
        ("-c:".into(), format!("powershell -c:{s}")),
        ("-CommandWithArgs".into(), format!("pwsh -CommandWithArgs {q}")),
        ("-cwa".into(), format!("pwsh -cwa {q}")),
        ("after -NoProfile".into(), format!("powershell -NoProfile -c {q}")),
        ("after -NoP -Ex Bypass".into(), format!("powershell -NoP -Ex Bypass -c {q}")),
        ("default form after -NoProfile".into(), format!("powershell -NoProfile {s}")),
        ("default form after -ep bypass".into(), format!("powershell -ep bypass {s}")),
        ("a program path".into(), format!("\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -c {q}")),
        ("pwsh.exe".into(), format!("pwsh.exe -c {q}")),
        ("the ISE".into(), format!("powershell_ise -c {q}")),
        ("a here-string to -c".into(), format!("powershell -c @'\n{s}\n'@")),
        ("the quote not escaped".into(), format!("powershell -c \"{s}\"")),
        ("after -NoExit and a value".into(), format!("pwsh -NoExit -WindowStyle Hidden -c {q}")),
    ];
    // After every parameter that takes a value, with a value, in every spelling it has.
    for p in PS_PARAMS.iter().filter(|p| p.takes == Takes::Value) {
        for name in std::iter::once(p.name).chain(p.short.iter().copied()) {
            v.push((format!("after -{name} value"), format!("pwsh -{name} value -c {q}")));
            v.push((format!("after /{name} value"), format!("pwsh /{name} value -c {q}")));
            v.push((format!("after -{name}:value"), format!("pwsh -{name}:value -c {q}")));
            v.push((format!("default form after -{name} value"), format!("pwsh -{name} value {s}")));
        }
    }
    // After a parameter that may or may not take a value, and after a start of a name that is more than one
    // parameter, a word is a value in one reading and a command in the other.
    for p in PS_PARAMS.iter().filter(|p| p.takes == Takes::Either) {
        for name in std::iter::once(p.name).chain(p.short.iter().copied()) {
            v.push((format!("after -{name} value"), format!("pwsh -{name} value -c {q}")));
            v.push((format!("after -{name}"), format!("pwsh -{name} -c {q}")));
            v.push((format!("default form after -{name} value"), format!("pwsh -{name} value {s}")));
        }
    }
    for name in ["i", "s", "co", "n", "no"] {
        // A word after it is a value only where some parameter it starts takes one.
        if resolve(name).iter().any(|p| matches!(p.takes, Takes::Value | Takes::Either)) {
            v.push((format!("after the shared start -{name} value"), format!("pwsh -{name} value -c {q}")));
        }
        v.push((format!("after the shared start -{name}"), format!("pwsh -{name} -c {q}")));
    }
    // A double quote written bare is taken off by the shell before PowerShell sees it.
    if s.contains('"') {
        v.retain(|(what, _)| !(what.starts_with("default form") || what.contains("default form") || what == "-c:" || what == "the quote not escaped" || what == "a here-string to -c"));
    }
    // Inside `cmd`, which starts the PowerShell and is judged by what it starts.
    if !s.contains(['"', '\n', '\r', '%', '^', '&', '|']) {
        v.push(("in cmd /c".into(), format!("cmd /c powershell -c {q}")));
        v.push(("in cmd /d /s /c".into(), format!("cmd.exe /d /s /c \"powershell -c {s}\"")));
        v.push(("in cmd /k".into(), format!("cmd /k powershell {s}")));
    }
    v
}

/// What the bare command is judged as, for a session of each of three levels.
fn bare(name: &str) -> [u8; 3] {
    KINDS.map(|k| judge(&format!("powershell -Command {name} x"), &k.profile()))
}

fn each_name() -> Vec<&'static str> {
    ps_all_names().iter().map(String::as_str).collect()
}

/// The matrix of verbs and nouns is what is refused: a verb that changes, for a noun the table
/// refuses any of them for, is refused to every session, and a verb that reads is let through.
#[test]
fn the_matrix_of_verbs_and_nouns_is_what_is_refused() {
    let mut refused = 0;
    for (group, nouns) in [("persist", PERSIST_NOUNS), ("impair", IMPAIR_NOUNS), ("elevate", ELEVATE_NOUNS)] {
        for noun in nouns {
            for verb in CHANGING {
                let name = format!("{verb}-{noun}");
                assert_eq!(bare(&name), [2, 2, 2], "{group}: {name} changes and is refused to every session");
                refused += 1;
            }
            for verb in READING {
                let name = format!("{verb}-{noun}");
                assert_eq!(bare(&name), [0, 0, 0], "{group}: {name} only reads");
            }
        }
    }
    assert!(refused > 500, "{refused}");
    // The cmdlets of the families, written out.
    for name in [
        "Invoke-WmiMethod -Class Win32_Process -Name Create",
        "iwmi -Class Win32_Process -Name Create",
        "Get-WmiObject Win32_ShadowCopy | Remove-WmiObject",
        "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance",
        "New-CimInstance -Namespace root/subscription -ClassName __EventFilter",
        "Register-WmiEvent -Class x",
        "Restart-Service x",
        "Suspend-Service x",
        "Remove-Service x",
        "Disable-ScheduledTask x",
        "Stop-ScheduledTask x",
        "Register-ScheduledJob x",
        "Remove-NetFirewallRule -All",
        "Enable-NetFirewallRule x",
        "Remove-LocalUser x",
        "Enable-LocalUser x",
        "Remove-LocalGroupMember g x",
        "Limit-EventLog -LogName Security -MaximumSize 64KB",
        "nlu x -NoPassword",
        "algm Administrators x",
        "Start-Process cmd -Credential $c",
        "Start-Process cmd -Cred $c",
        "Set-ExecutionPolicy Bypass",
        "Set-Acl x $a",
        "Set-ItemProperty -Path HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -Name x -Value y",
        "New-ItemProperty -Path 'HKCU:/Software/Microsoft/Windows/CurrentVersion/RunOnce' -Name x",
    ] {
        for k in KINDS {
            assert_eq!(judge(&format!("powershell -Command {name}"), &k.profile()), 2, "{name}: {k:?}");
        }
    }
    for name in ["Get-Service", "Get-ScheduledTask", "Get-WmiObject Win32_OperatingSystem", "Get-CimInstance Win32_Process", "Test-NetConnection x", "Get-NetFirewallRule", "Get-LocalUser", "Get-EventLog -LogName Security", "Get-Acl x", "Get-ExecutionPolicy", "Get-ItemProperty HKCU:\\Software\\x", "Set-ItemProperty HKCU:\\Software\\x -Name y -Value 1", "Start-Process notepad", "Stop-Process -Name node"] {
        for k in KINDS {
            assert_eq!(judge(&format!("powershell -Command {name}"), &k.profile()), 0, "{name}: {k:?}");
        }
    }
}

/// An alias is judged as its cmdlet, in every wrapper.
#[test]
fn an_alias_is_judged_as_its_cmdlet() {
    for (alias, cmdlet) in policy::win::psline::ALIASES {
        assert_eq!(bare(alias), bare(cmdlet), "{alias}");
        assert_eq!(resolve_alias(alias), *cmdlet);
    }
}

/// The closure: every command and alias, in every wrapper, for a session of every level, comes
/// to at least what the bare command does, and the developer is never judged.
#[test]
fn every_wrapper_is_at_least_as_strict_as_the_bare_command() {
    let names = each_name();
    assert!(names.len() > 800, "{} names", names.len());
    let (mut lines, mut judged) = (0usize, 0usize);
    // A line comes to at least what the bare command does for a session of each level, and is never judged for the developer.
    let check = |name: &str, raw: &str, base: [u8; 3]| {
        for (i, k) in KINDS.iter().enumerate() {
            let got = judge(raw, &k.profile());
            assert!(got >= base[i], "{name} as {k:?}: {raw:?} came to {got}, the bare command to {}", base[i]);
        }
        let tool = if raw.starts_with("pwsh") { "pwsh" } else { "powershell" };
        assert_eq!(decide_tool(tool, &Line::parse(raw, true), None), Decision::ALLOW, "the developer: {raw:?}");
    };
    for name in &names {
        let base = bare(name);
        if base == [0, 0, 0] {
            continue;
        }
        judged += 1;
        // Every host form is tried for every thirteenth name, every alias and every command that is no
        // verb and noun of the matrix; every statement form for a third of the names, rotating, and the bare one for all.
        let all_hosts = judged % 13 == 0 || policy::win::psline::ALIASES.iter().any(|(a, c)| a == name || c == name) || !name.contains('-');
        for (form, (_, s)) in statements(name, "x").into_iter().enumerate() {
            if form != 0 && (form + judged) % 3 != 0 && !all_hosts {
                continue;
            }
            let mut raws = vec![format!("powershell -c {}", quote(&s))];
            if all_hosts && (s == format!("{name} x") || judged % 97 == 0) {
                raws.extend(hosts(&s).into_iter().map(|(_, r)| r));
            }
            for raw in raws {
                check(name, &raw, base);
                lines += 1;
            }
        }
    }
    // A few commands, one of each effect, in every statement form inside every host form.
    for name in ["stop-service", "clear-eventlog", "new-localuser", "invoke-webrequest"] {
        let base = bare(name);
        for (_, s) in statements(name, "x") {
            for (_, raw) in hosts(&s) {
                check(name, &raw, base);
                lines += 1;
            }
        }
    }
    assert!(judged > 700 && lines > 30_000, "{judged} names judged, {lines} lines");
}

/// A host form that names no command: each is judged as the bare command is not judged at all, so a
/// line the property would pass vacuously is shown to carry something. For each wrapper there
/// is a command that it exposes and only it does.
#[test]
fn each_wrapper_alone_exposes_the_command() {
    let s = "Stop-Service x";
    for (what, raw) in hosts(s) {
        for k in KINDS {
            assert_eq!(judge(&raw, &k.profile()), 2, "{what}: {raw:?} as {k:?}");
        }
    }
    for (what, raw) in statements("Stop-Service", "x") {
        let line = format!("powershell -c {}", quote(&raw));
        for k in KINDS {
            assert_eq!(judge(&line, &k.profile()), 2, "{what}: {line:?} as {k:?}");
        }
    }
}

/// Work in a hostile line is linear: each shape, at the longest a line can be and far beyond it,
/// is decided in the time a decision on a worker may take.
#[test]
fn a_hostile_line_is_decided_in_bounded_time() {
    let bound = if cfg!(debug_assertions) { 3_000 } else { 200 };
    let shapes: [(&str, String); 14] = [
        ("a million dashes", "-".repeat(1_000_000)),
        ("a million quotes", "\"".repeat(1_000_000)),
        ("a million single quotes", "'".repeat(1_000_000)),
        ("a hundred thousand brackets", "(".repeat(100_000)),
        ("a hundred thousand here-strings", "@'\n".repeat(100_000)),
        ("a million tokens", "a ".repeat(500_000)),
        ("a million separators", "a;".repeat(500_000)),
        ("joined strings", "'a'+".repeat(250_000)),
        ("patterns", "Stop-Serv*; ".repeat(80_000)),
        ("calls", "& ".repeat(500_000)),
        ("parameters that may take a value", "-i ".repeat(300_000)),
        ("subexpressions", "$(".repeat(200_000)),
        ("a script path", format!("{}.ps1", "a".repeat(900_000))),
        ("ten megabytes", "x".repeat(10_000_000)),
    ];
    for (what, body) in shapes {
        for head in ["powershell -c ", "powershell ", "pwsh -NoProfile -i "] {
            let raw = format!("{head}{body}");
            let started = std::time::Instant::now();
            let line = Line::parse(&raw, true);
            for k in KINDS {
                let _ = decide_with(&k.profile(), "powershell", &line);
            }
            let ms = started.elapsed().as_millis();
            eprintln!("timing decide {what} after {head:?}: {ms} ms");
            assert!(ms < bound, "{what} after {head:?}: {ms} ms");
        }
    }
}
