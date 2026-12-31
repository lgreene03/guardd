//! The registry's places and what a session may do to each: every key and
//! value of the table, refused or told by what it is, in every spelling of
//! its key, and the developer never judged.

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::Decision;
use policy::win::places;
use policy::win::regplaces::{self, Class, ENTRIES, ENVIRONMENT_REFUSED, Entry, Hives, Level, NO_KEY, Op, Values};
use policy::win::registry::{Keys, parse};

const SID: &str = "S-1-5-21-1-2-3-1001";

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None }
}

fn keys(spelling: &str) -> Keys {
    parse(spelling, Some(SID), false)
}

/// A key name that fits a pattern of the table.
fn sample(pattern: &str) -> String {
    match pattern {
        "*" => "x".to_owned(),
        p if p.ends_with('*') => format!("{p}x"),
        p => p.to_owned(),
    }
}

/// The key of an entry, written in a hive's name, with the case it is
/// written in by the page: capitals at each name's start.
fn spellings(entry: &Entry, user: bool, inside: bool) -> Vec<String> {
    let names: Vec<String> = entry.key.iter().map(|p| sample(p)).chain(inside.then(|| "sub".to_owned())).collect();
    let tail = names.join("\\");
    let title = names.iter().map(|n| n.chars().next().map_or(String::new(), |c| c.to_uppercase().collect::<String>() + &n[c.len_utf8()..])).collect::<Vec<_>>().join("\\");
    let mut out = Vec::new();
    if user {
        out.extend([
            format!(r"HKCU\{tail}"),
            format!(r"HKEY_CURRENT_USER\{title}"),
            format!(r"hkcu:\{tail}"),
            format!(r"HKU\{SID}\{tail}"),
            format!(r"HKEY_USERS\{}\{}", SID.to_lowercase(), title.to_uppercase()),
            format!(r"\REGISTRY\USER\{SID}\{tail}"),
        ]);
        if entry.key.starts_with(&["software", "classes"]) {
            out.push(format!(r"HKU\{SID}_Classes\{}", names[2..].join("\\")));
            out.push(format!(r"HKCR\{}", names[2..].join("\\")));
        }
    } else {
        out.extend([
            format!(r"HKLM\{tail}"),
            format!(r"HKEY_LOCAL_MACHINE\{title}"),
            format!(r"hklm:\{tail}"),
            format!(r"\REGISTRY\MACHINE\{title}"),
            format!(r"Registry::HKEY_LOCAL_MACHINE\{tail}"),
        ]);
        if entry.key.first() == Some(&"software") {
            out.push(format!(r"HKLM\SOFTWARE\Wow6432Node\{}", names[1..].join("\\")));
        }
        if entry.key.starts_with(&["software", "classes"]) {
            out.push(format!(r"HKCR\{}", names[2..].join("\\")));
        }
        if entry.key.first() == Some(&"system") && entry.key.get(1) == Some(&"currentcontrolset") {
            out.push(format!(r"HKLM\SYSTEM\ControlSet001\{}", names[2..].join("\\")));
            out.push(format!(r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\{}", names[2..].join("\\")));
        }
    }
    out
}

/// What a session of `kind` should get for an op on one entry.
fn expected(entry: &Entry, kind: AgentKind, read: bool) -> Verdict {
    if read && entry.class != Class::Secret {
        return Verdict::Allow;
    }
    let told = entry.level == Level::Told && !tag(kind).profile().planting_refused && entry.class != Class::Secret;
    if told { Verdict::Log } else { Verdict::Deny }
}

fn ops(entry: &Entry) -> Vec<(Op<'static>, bool)> {
    match entry.values {
        Values::Any => vec![(Op::Set("anything"), false), (Op::Create, false), (Op::Delete(None), false), (Op::Delete(Some("anything")), false)],
        Values::Named(names) => names.iter().flat_map(|n| [(Op::Set(n), false), (Op::Delete(Some(n)), false)]).collect(),
        Values::NamedOrKey(names) => names.iter().flat_map(|n| [(Op::Set(n), false), (Op::Delete(Some(n)), false)]).chain([(Op::Create, false), (Op::Delete(None), false)]).collect(),
    }
}

fn run(k: &Keys, op: Op<'_>, agent: Option<&AgentTag>) -> Decision {
    match op {
        Op::Set(v) => regplaces::decide_set(k, v, agent),
        Op::Create => regplaces::decide_create(k, agent),
        Op::Delete(v) => regplaces::decide_delete(k, v, agent),
        Op::Read(v) => regplaces::decide_read(k, v, agent),
    }
}

/// Each key and value of the table is refused or told as its class says, to
/// each kind of session, in every spelling of its key.
#[test]
fn each_key_and_value_of_the_table_is_judged_by_its_class_in_every_spelling() {
    let (agent, script, ci) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript), tag(AgentKind::CiStep));
    let mut judged = 0;
    for entry in ENTRIES {
        let hives: &[bool] = match entry.hives {
            Hives::Machine => &[false],
            Hives::User => &[true],
            Hives::Both => &[false, true],
        };
        for &user in hives {
            for inside in [false, entry.below] {
                for spelt in spellings(entry, user, inside) {
                    let k = keys(&spelt);
                    for (op, _) in ops(entry) {
                        for t in [&agent, &script, &ci] {
                            // A key made below one that only has some values that matter is not one.
                            let d = run(&k, op, Some(t));
                            let want = if inside && matches!(entry.values, Values::Named(_)) { None } else { Some(expected(entry, t.kind, false)) };
                            // Another entry may be stricter for the same key; never looser.
                            if let Some(want) = want {
                                assert!(
                                    d.would == want || (d.would == Verdict::Deny && want == Verdict::Log),
                                    "{spelt} {op:?} by {:?}: {d:?}, wanted {want:?} ({:?})",
                                    t.kind,
                                    entry.rows
                                );
                                if d.would == want {
                                    assert!(d.rule.is_some());
                                }
                                judged += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(judged > 6000, "{judged} judgements");
}

/// A decision cites one of the four rules the classes name, in plain words.
#[test]
fn a_decision_has_its_classes_rule_and_plain_words() {
    let script = tag(AgentKind::InstallScript);
    for entry in ENTRIES {
        let user = entry.hives != Hives::Machine;
        let spelt = spellings(entry, user, false).remove(0);
        let (op, _) = ops(entry).remove(0);
        let d = run(&keys(&spelt), op, Some(&script));
        assert_eq!(d.would, Verdict::Deny, "{spelt}");
        assert!(!d.reason.is_empty() && !d.reason.contains("  ") && !d.reason.ends_with('.'), "{}", d.reason);
        assert!(matches!(d.rule, Some("R-013" | "R-017" | "R-020" | "R-027" | "R-037")), "{spelt}: {d:?}");
    }
}

/// A value that does not matter on a key where only some do is let through,
/// and the same on another hive.
#[test]
fn a_value_that_does_not_matter_is_let_through() {
    let script = Some(tag(AgentKind::InstallScript));
    let agent = Some(tag(AgentKind::ClaudeCode));
    let allowed = |d: Decision| assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{d:?}");
    let denied = |d: Decision, rule: &str| assert_eq!((d.would, d.rule), (Verdict::Deny, Some(rule)), "{d:?}");
    // The account's environment: a logon script is refused (T1037.001).
    denied(regplaces::decide_set(&keys(r"HKCU\Environment"), "UserInitMprLogonScript", script.as_ref()), "R-013");
    denied(regplaces::decide_set(&keys(r"HKCU\Environment"), "userinitmprlogonscript", agent.as_ref()), "R-013");
    // The desktop: a wallpaper is let through, a screensaver is not (T1546.002).
    allowed(regplaces::decide_set(&keys(r"HKCU\Control Panel\Desktop"), "Wallpaper", script.as_ref()));
    denied(regplaces::decide_set(&keys(r"HKCU\Control Panel\Desktop"), "SCRNSAVE.EXE", script.as_ref()), "R-013");
    // A service's display name is let through, its program is not, nor is making the service.
    allowed(regplaces::decide_set(&keys(r"HKLM\SYSTEM\CurrentControlSet\Services\Example"), "DisplayName", script.as_ref()));
    denied(regplaces::decide_set(&keys(r"HKLM\SYSTEM\CurrentControlSet\Services\Example"), "ImagePath", script.as_ref()), "R-017");
    denied(regplaces::decide_create(&keys(r"HKLM\SYSTEM\CurrentControlSet\Services\Example"), script.as_ref()), "R-017");
    denied(regplaces::decide_set(&keys(r"HKLM\SYSTEM\CurrentControlSet\Services\Example\Parameters"), "ServiceDll", script.as_ref()), "R-017");
    allowed(regplaces::decide_set(&keys(r"HKLM\SYSTEM\CurrentControlSet\Services\Example\Parameters"), "Timeout", script.as_ref()));
    // A run key is every value, and a new one.
    denied(regplaces::decide_set(&keys(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"), "Updater", script.as_ref()), "R-013");
    denied(regplaces::decide_delete(&keys(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"), Some("Updater"), script.as_ref()), "R-013");
    allowed(regplaces::decide_set(&keys(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"), "Hidden", script.as_ref()));
    // The page's own example is a subkey: RunOnceEx\0001\Depend (T1547.001).
    denied(regplaces::decide_set(&keys(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend"), "1", script.as_ref()), "R-013");
    denied(regplaces::decide_create(&keys(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001"), script.as_ref()), "R-013");
    denied(regplaces::decide_set(&keys(r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce\sub"), "x", script.as_ref()), "R-013");
    // The protections: account control, credentials in memory, the event log's start.
    denied(regplaces::decide_set(&keys(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"), "EnableLUA", script.as_ref()), "R-037");
    allowed(regplaces::decide_set(&keys(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"), "ShutdownWithoutLogon", script.as_ref()));
    denied(regplaces::decide_set(&keys(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"), "UseLogonCredential", script.as_ref()), "R-037");
    denied(regplaces::decide_set(&keys(r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog"), "Start", script.as_ref()), "R-037");
    // Image file execution options: a debugger, not a program's own settings.
    denied(regplaces::decide_set(&keys(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe"), "Debugger", script.as_ref()), "R-013");
    allowed(regplaces::decide_set(&keys(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\app.exe"), "VerifierDlls_note", script.as_ref()));
    // What a key is under another hive is not what it is under this one.
    allowed(regplaces::decide_set(&keys(r"HKLM\Environment"), "UserInitMprLogonScript", script.as_ref()));
    allowed(regplaces::decide_set(&keys(r"HKCU\SYSTEM\CurrentControlSet\Services\Example"), "ImagePath", script.as_ref()));
    // Not a key of the table at all.
    allowed(regplaces::decide_set(&keys(r"HKCU\Software\Vendor\App"), "Setting", script.as_ref()));
    allowed(regplaces::decide_create(&keys(r"HKLM\SOFTWARE\Vendor"), script.as_ref()));
    allowed(regplaces::decide_set(&keys(r"Software\Microsoft\Windows\CurrentVersion\Run"), "x", script.as_ref()));
}

/// A file type's handler is told to an agent in the account's hive, where installers write it, and
/// refused in the machine's; to a script it is refused in both.
#[test]
fn a_file_type_handler_is_told_to_an_agent_in_the_account_hive_and_refused_in_the_machine_hive() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    let user = keys(r"HKCU\Software\Classes\.txt");
    let machine = keys(r"HKLM\SOFTWARE\Classes\.txt");
    let d = |k: &Keys, t: &AgentTag| regplaces::decide_set(k, "", Some(t));
    assert_eq!((d(&user, &agent).would, d(&user, &script).would), (Verdict::Log, Verdict::Deny));
    assert_eq!((d(&machine, &agent).would, d(&machine, &script).would), (Verdict::Deny, Verdict::Deny));
    // The merged view is both: the write lands in one of them, and the stricter says.
    assert_eq!(regplaces::decide_set(&keys(r"HKCR\.txt"), "", Some(&agent)).would, Verdict::Deny);
    // Any extension, not one.
    for ext in [".cfg", ".ps1", ".x"] {
        assert_eq!(regplaces::decide_set(&keys(&format!(r"HKCU\Software\Classes\{ext}")), "", Some(&agent)).would, Verdict::Log, "{ext}");
    }
    assert_eq!(regplaces::decide_set(&keys(r"HKCU\Software\Classes\cfgfile"), "", Some(&agent)).would, Verdict::Allow, "a class that is not an extension's key");
    let handler = |hive: &str| keys(&format!(r"{hive}\Software\Classes\txtfile\shell\open\command"));
    assert_eq!(regplaces::decide_set(&handler("HKCU"), "", Some(&agent)).would, Verdict::Log);
    assert_eq!(regplaces::decide_set(&handler("HKCU"), "", Some(&script)).would, Verdict::Deny);
    // A handler of folders is code run by the shell for everything.
    assert_eq!(regplaces::decide_set(&keys(r"HKCU\Software\Classes\Folder\shell\open\command"), "DelegateExecute", Some(&agent)).would, Verdict::Deny);
    // An in-process COM server is refused to an agent in the account's own hive.
    assert_eq!(regplaces::decide_set(&keys(r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32"), "", Some(&agent)).would, Verdict::Deny);
}

/// Credentials in the registry are refused to read as well as to write.
#[test]
fn credentials_in_the_registry_are_refused_to_read() {
    let agent = Some(tag(AgentKind::ClaudeCode));
    for (key, value) in [
        (r"HKLM\SAM\SAM\Domains\Account\Users\000001F4", Some("V")),
        (r"HKLM\SECURITY\Policy\Secrets\$MACHINE.ACC\CurrVal", None),
        (r"HKCU\Software\Microsoft\Office\16.0\Outlook\Profiles\Outlook\9375CFF0413111d3B88A00104B2A6676\00000001", Some("IMAP Password")),
        (r"HKCU\Software\SimonTatham\PuTTY\Sessions\prod", Some("ProxyPassword")),
    ] {
        let d = regplaces::decide_read(&keys(key), value, agent.as_ref());
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{key}: {d:?}");
        assert_eq!(regplaces::decide_read(&keys(key), value, None).would, Verdict::Allow, "the developer");
    }
    // A key that runs code is no secret: reading it is let through.
    assert_eq!(regplaces::decide_read(&keys(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"), None, agent.as_ref()).would, Verdict::Allow);
    assert_eq!(regplaces::decide_read(&keys(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"), Some("ProductName"), agent.as_ref()).would, Verdict::Allow);
}

/// For the registry: with no session nothing is refused or told, on any key
/// or value in any spelling, and an ambiguous name is no exception.
#[test]
fn the_developer_is_never_judged() {
    let mut n = 0;
    for entry in ENTRIES {
        for user in [false, true] {
            for inside in [false, true] {
                for spelt in spellings(entry, user, inside) {
                    let k = keys(&spelt);
                    for (op, _) in ops(entry).into_iter().chain([(Op::Read(None), true), (Op::Read(Some("V")), true)]) {
                        let d = run(&k, op, None);
                        assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{spelt} {op:?}: {d:?}");
                        n += 1;
                    }
                }
            }
        }
    }
    for odd in [parse("HKLM\\Software\0\\Run", None, false), parse(r"HKLM\Software\Run\", None, false), parse(r"HKLM\Software\Run", None, true)] {
        for op in [Op::Set("x"), Op::Create, Op::Delete(None), Op::Read(None)] {
            assert_eq!(run(&odd, op, None).would, Verdict::Allow);
            n += 1;
        }
    }
    assert!(n > 8_000, "{n} decisions");
}

/// A name that could be more than one key is refused a session whatever it
/// is, written, and let through read.
#[test]
fn an_ambiguous_name_is_refused_to_a_session_that_writes_it() {
    let script = Some(tag(AgentKind::InstallScript));
    let agent = Some(tag(AgentKind::ClaudeCode));
    for k in [
        parse("HKCU\\Software\\Vendor\\App\0Hidden", Some(SID), false),
        parse(r"HKCU\Software\Vendor\App\", Some(SID), false),
        parse(r"HKCU\Software\\Vendor", Some(SID), false),
        parse(r"HKCU\Software\Vendor\App", Some(SID), true),
    ] {
        assert!(k.ambiguous);
        for t in [&script, &agent] {
            for op in [Op::Set("x"), Op::Create, Op::Delete(None), Op::Delete(Some("x"))] {
                let d = run(&k, op, t.as_ref());
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{k:?} {op:?}");
            }
            assert_eq!(run(&k, Op::Read(None), t.as_ref()).would, Verdict::Allow);
        }
    }
    // The same name with nothing ambiguous in it is let through.
    assert_eq!(regplaces::decide_create(&keys(r"HKCU\Software\Vendor\App"), script.as_ref()).would, Verdict::Allow);
}

/// Every row of the registry group is served by a place, here or among the
/// files, or said to name no key.
#[test]
fn every_registry_row_is_served_or_said_to_name_no_key() {
    let tsv = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/attack-coverage.tsv")).unwrap();
    let all: std::collections::HashSet<&str> = tsv.lines().skip(1).filter_map(|l| l.split('\t').next()).collect();
    let registry_rows: Vec<&str> = include_str!("windows-row-ids.txt").lines().filter_map(|l| l.strip_suffix("\tREG")).collect();
    assert!(registry_rows.len() >= 40, "the registry group: {}", registry_rows.len());
    let served = regplaces::rows();
    let files = places::rows();
    for r in &served {
        assert!(all.contains(*r), "{r} is in no row of the map");
    }
    for (r, why) in NO_KEY {
        assert!(all.contains(*r) && !why.is_empty(), "{r}");
        assert!(!served.contains(r) && !files.contains(r), "{r} is served and said to name no key");
    }
    for r in &registry_rows {
        let named = served.contains(r) || files.contains(r) || NO_KEY.iter().any(|(n, _)| n == r);
        assert!(named, "{r} is neither served nor said to name no key");
    }
    // The file group's rows that name a key are served here.
    for r in places::IN_THE_REGISTRY {
        assert!(served.contains(r), "{r}");
    }
}

/// A key of any length is judged in bounded work.
#[test]
fn work_is_bounded_on_long_keys() {
    let script = Some(tag(AgentKind::InstallScript));
    let started = std::time::Instant::now();
    for spelt in [
        format!(r"HKLM\SOFTWARE\{}", "a".repeat(32_767)),
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", r"a\".repeat(16_000)),
        format!(r"HKCU\{}", r"Software\Classes\.x\shell\".repeat(5_000)),
        format!("HKLM\\{}", "a\0\\".repeat(10_000)),
    ] {
        let k = keys(&spelt);
        let _ = regplaces::decide_set(&k, "ImagePath", script.as_ref());
        let _ = regplaces::decide_create(&k, script.as_ref());
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
}

/// What each of the two kinds of session gets, written out by hand from the page of each row and not read from the
/// table: the key, the operation (`set:VALUE`, `create`, `delete`, `delete:VALUE`, `read:VALUE`), and what an agent
/// and what an install script get, `deny R-013`, `log R-013` (told) or `allow`. The developer gets `allow` in each.
const BY_HAND: &[(&str, &str, &str, &str)] = &[
    // What runs at a login (Learn, "Run and RunOnce Registry Keys").
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "set:Updater", "deny R-013", "deny R-013"),
    (r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "set:Setup", "deny R-013", "deny R-013"),
    // cmd's AutoRun, run by every command prompt started without /d (Learn, `cmd`), by the account and by the machine.
    (r"HKCU\Software\Microsoft\Command Processor", "set:AutoRun", "deny R-013", "deny R-013"),
    (r"HKLM\Software\Microsoft\Command Processor", "set:AutoRun", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Command Processor", "set:AutoRun", "deny R-013", "deny R-013"),
    (r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Command Processor", "set:autorun", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Microsoft\Command Processor", "delete:AutoRun", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Microsoft\Command Processor", "set:EnableExtensions", "allow", "allow"),
    (r"HKCU\Software\Microsoft\Command Processor", "create", "allow", "allow"),
    // Environment variables kept in the registry (Learn, "Environment Variables"; T1574.012): the account's are told
    // to an agent and refused to a script, the machine's refused, and those that load code or that Windows sets refused.
    (r"HKCU\Environment", "set:Path", "log R-013", "deny R-013"),
    (r"HKCU\Environment", "set:NODE_OPTIONS", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:DOTNET_STARTUP_HOOKS", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:COMPlus_ETWEnabled", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:DOTNET_ETWEnabled", "deny R-013", "deny R-013"),
    (r"HKCU\Volatile Environment", "set:COR_PROFILER", "deny R-013", "deny R-013"),
    (r"HKCU\Volatile Environment", "set:Path", "log R-013", "deny R-013"),
    (r"HKCU\Environment", "delete:Path", "log R-013", "deny R-013"),
    (r"HKU\S-1-5-21-1-2-3-1001\Environment", "set:Path", "log R-013", "deny R-013"),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "set:Path", "deny R-013", "deny R-013"),
    (r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment", "set:NODE_OPTIONS", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:COR_ENABLE_PROFILING", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:COR_PROFILER", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:COR_PROFILER_PATH", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:CORECLR_ENABLE_PROFILING", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:CORECLR_PROFILER_PATH_64", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:windir", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:SystemRoot", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:ComSpec", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:PATHEXT", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:PSModulePath", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:TEMP", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:ProgramFiles(x86)", "deny R-013", "deny R-013"),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "set:COR_PROFILER", "deny R-013", "deny R-013"),
    (r"HKCU\Environment", "set:UserInitMprLogonScript", "deny R-013", "deny R-013"),
    // A program is launched in place of another, or a debugger is run when it ends (T1546.012): making the key is the same.
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "create", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "delete", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "set:Debugger", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "set:UseFilter", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\0", "set:Debugger", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\0", "create", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "set:MitigationOptions", "allow", "allow"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe", "set:MonitorProcess", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe", "create", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{11111111-2222-3333-4444-555555555555}", "set:DatabasePath", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "set:Userinit", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "set:Taskman", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "set:DefaultUserName", "allow", "allow"),
    // COM: each way a class's code is named (T1546.015).
    (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", "set:", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocHandler32", "set:", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\LocalServer32", "set:", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\TreatAs", "set:", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\ScriptletURL", "set:", "deny R-013", "deny R-013"),
    (r"HKCR\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocHandler32", "set:", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\ProgID", "set:", "allow", "allow"),
    // The keys a program run with more rights looks to for a handler (T1548.002 names ms-settings and mscfile): a route to a token that Linux refuses to every session.
    (r"HKCU\Software\Classes\ms-settings\shell\open\command", "set:", "deny R-027", "deny R-027"),
    (r"HKCU\Software\Classes\ms-settings\shell\open\command", "set:DelegateExecute", "deny R-027", "deny R-027"),
    (r"HKCU\Software\Classes\ms-settings", "create", "deny R-027", "deny R-027"),
    (r"HKCU\Software\Classes\mscfile\shell\open\command", "set:", "deny R-027", "deny R-027"),
    (r"HKCU\Software\Classes\exefile\shell\open\command", "set:", "deny R-027", "deny R-027"),
    (r"HKCR\ms-settings\shell\open\command", "set:", "deny R-027", "deny R-027"),
    (r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\ICM\Calibration", "set:DisplayCalibrator", "deny R-027", "deny R-027"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ICM\Calibration", "create", "deny R-027", "deny R-027"),
    // A file type's handler is told to an agent in the account's hive and refused in the machine's.
    (r"HKCU\Software\Classes\txtfile\shell\open\command", "set:", "log R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Classes\txtfile\shell\open\command", "set:", "deny R-013", "deny R-013"),
    // The antivirus and the firewall (R-037).
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender", "set:DisableAntiSpyware", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "set:DisableRealtimeMonitoring", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths", "set:C:\\Temp", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "set:C:\\Temp", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions", "set:exe", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes", "set:x.exe", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses", "set:10.0.0.1", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "set:DisableRealtimeMonitoring", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features", "set:TamperProtection", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender", "set:DisableAntiSpyware", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Microsoft\Windows Defender", "set:ProductStatus", "allow", "allow"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend", "set:Start", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile", "set:EnableFirewall", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile", "set:EnableFirewall", "deny R-037", "deny R-037"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile", "set:EnableFirewall", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "set:EnableFirewall", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", "set:{rule}", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\mpssvc", "set:Start", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog", "set:Start", "deny R-037", "deny R-037"),
    // Services and what they load (R-017).
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", "set:ImagePath", "deny R-017", "deny R-017"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", "set:ServiceDll", "deny R-017", "deny R-017"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", "set:FailureActions", "deny R-017", "deny R-017"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", "create", "deny R-017", "deny R-017"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Example\Parameters", "set:ServiceDll", "deny R-017", "deny R-017"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", "set:DisplayName", "allow", "allow"),
    // Other places software of every kind does not write to.
    (r"HKLM\SYSTEM\Setup", "set:CmdLine", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist", "set:1", "deny R-013", "deny R-013"),
    (r"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", "set:1", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "set:Updater", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Microsoft\Office\16.0\Excel\Options", "set:OPEN", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Microsoft\Office\16.0\Excel\Options", "set:OPEN1", "deny R-013", "deny R-013"),
    (r"HKCU\Software\Microsoft\Office\16.0\Excel\Options", "set:Maximized", "allow", "allow"),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "set:DisableRestrictedAdmin", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "set:LmCompatibilityLevel", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "set:RunAsPPL", "deny R-037", "deny R-037"),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "set:Authentication Packages", "deny R-013", "deny R-013"),
    // The system's credentials are refused to read.
    (r"HKLM\SAM\SAM", "read:V", "deny R-020", "deny R-020"),
    // Not in the table at all.
    (r"HKCU\Software\Vendor\App", "set:Setting", "allow", "allow"),
    (r"HKLM\SOFTWARE\Vendor", "create", "allow", "allow"),
];

fn expectation(text: &str) -> (Verdict, Option<&str>) {
    match text.split_once(' ') {
        Some(("deny", rule)) => (Verdict::Deny, Some(rule)),
        Some(("log", rule)) => (Verdict::Log, Some(rule)),
        _ => (Verdict::Allow, None),
    }
}

fn by_text(k: &Keys, op: &str, agent: Option<&AgentTag>) -> Decision {
    match op.split_once(':') {
        Some(("set", v)) => regplaces::decide_set(k, v, agent),
        Some(("delete", v)) => regplaces::decide_delete(k, Some(v), agent),
        Some(("read", v)) => regplaces::decide_read(k, Some(v), agent),
        _ if op == "create" => regplaces::decide_create(k, agent),
        _ if op == "delete" => regplaces::decide_delete(k, None, agent),
        _ => panic!("{op}"),
    }
}

#[test]
fn each_key_by_hand_is_judged_as_its_page_says() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    for (spelt, op, for_agent, for_script) in BY_HAND {
        let k = keys(spelt);
        for (who, want) in [(&agent, for_agent), (&script, for_script)] {
            let d = by_text(&k, op, Some(who));
            let (verdict, rule) = expectation(want);
            assert_eq!((d.would, d.rule), (verdict, rule), "{spelt} {op} by {:?}: {d:?}", who.kind);
        }
        let outside = by_text(&k, op, None);
        assert_eq!((outside.would, outside.rule), (Verdict::Allow, None), "{spelt} {op}: the developer");
    }
    assert!(BY_HAND.len() >= 90, "{} rows", BY_HAND.len());
}

/// A key renamed is the key removed and the key made, and a value renamed is both its names: `RegRenameKey` can make
/// `InprocServer32` or `Run` out of a key that was neither (Learn, "RegRenameKey").
#[test]
fn a_rename_is_judged_by_both_names() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    let key = |spelt: &str, to: &str, who: Option<&AgentTag>| regplaces::decide_rename_key(&keys(spelt), to, who);
    let expect = |d: Decision, verdict: Verdict, rule: Option<&str>, said: &str| assert_eq!((d.would, d.rule), (verdict, rule), "{said}: {d:?}");
    // A key made one that names code, by a rename.
    for (from, to, rule, said) in [
        (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\Inproc", "InprocServer32", "R-013", "a COM server"),
        (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\Inproc", "inprochandler32", "R-013", "a COM handler"),
        (r"HKCR\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\Inproc", "InprocServer32", "R-013", "a COM server by HKCR"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Runx", "Run", "R-013", "the policy's run key"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Runx", "Run", "R-013", "a run key"),
        (r"HKLM\SYSTEM\CurrentControlSet\Services\Old", "NewService", "R-017", "a service"),
        (r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\Old", "DomainProfile", "R-037", "a firewall profile"),
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\old.exe", "sethc.exe", "R-013", "a program launched in place of another"),
        (r"HKCU\Software\Classes\ms-settings2", "ms-settings", "R-027", "a handler a program with more rights reads"),
        (r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Runx", "Run", "R-013", "a run key by the account's SID"),
        // Below the new name, where the entry takes subkeys, or above it, and by a path of names.
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Foo", r"Run\x", "R-013", "a path under a run key"),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Foo", "Run", "R-013", "a run key of the machine"),
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogonx", "Winlogon", "R-013", "a key whose values alone matter, made that key"),
        (r"HKCU\Environmentx", "Environment", "R-013", "the account's environment, which has no subkey that matters"),
    ] {
        expect(key(from, to, Some(&script)), Verdict::Deny, Some(rule), said);
        let by_agent = key(from, to, Some(&agent));
        assert!(by_agent.would == Verdict::Deny || by_agent.would == Verdict::Log, "{said}: {by_agent:?}");
        expect(key(from, to, None), Verdict::Allow, None, &format!("{said} by the developer"));
    }
    // A key that runs code renamed away.
    expect(key(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "RunOff", Some(&script)), Verdict::Deny, Some("R-013"), "a run key renamed away");
    // A file type's key is told to an agent in the account's hive.
    expect(key(r"HKCU\Software\Classes\x", ".foo", Some(&agent)), Verdict::Log, Some("R-013"), "a file type, told");
    expect(key(r"HKCU\Software\Classes\x", ".foo", Some(&script)), Verdict::Deny, Some("R-013"), "a file type, to a script");
    // A key made one that is told to an agent and no other entry covers: the account's program paths.
    expect(key(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Foo", "App Paths", Some(&agent)), Verdict::Log, Some("R-027"), "a program path, told");
    expect(key(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Foo", "App Paths", Some(&script)), Verdict::Deny, Some("R-027"), "a program path, to a script");
    // What is no place of the table is let through, whatever it is renamed to.
    expect(key(r"HKCU\Software\Vendor\App", "Other", Some(&script)), Verdict::Allow, None, "an application's key");
    expect(key(r"HKCU\Software\Vendor\App", r"Deep\Name", Some(&script)), Verdict::Allow, None, "a path that is no place");
    // A name that is empty or has a NUL, or a key that could be more than one, is refused.
    for to in ["", "a\0b", "\\"] {
        expect(key(r"HKCU\Software\Vendor\App", to, Some(&agent)), Verdict::Deny, Some("R-013"), "a name that is none");
    }
    expect(regplaces::decide_rename_key(&parse("HKCU\\Software\\Vendor\\Ap\0p", Some(SID), false), "Other", Some(&agent)), Verdict::Deny, Some("R-013"), "an ambiguous key");
    // A value renamed: both names are judged.
    let value = |spelt: &str, old: &str, new: &str, who: Option<&AgentTag>| regplaces::decide_rename_value(&keys(spelt), old, new, who);
    expect(value(r"HKCU\Environment", "Other", "COR_PROFILER", Some(&script)), Verdict::Deny, Some("R-013"), "onto a name that loads code");
    expect(value(r"HKCU\Environment", "COR_PROFILER", "Other", Some(&script)), Verdict::Deny, Some("R-013"), "off a name that loads code");
    expect(value(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "A", "B", Some(&script)), Verdict::Deny, Some("R-013"), "in a run key");
    expect(value(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "x", "Debugger", Some(&script)), Verdict::Deny, Some("R-013"), "onto a debugger");
    expect(value(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "Debugger", "x", Some(&script)), Verdict::Deny, Some("R-013"), "off a debugger");
    expect(value(r"HKCU\Software\Vendor\App", "Old", "New", Some(&script)), Verdict::Allow, None, "an application's value");
    expect(value(r"HKCU\Environment", "COR_PROFILER", "COR_PROFILER_PATH", None), Verdict::Allow, None, "by the developer");
}

/// A read of a credential store is refused to every program: no program is let read what a session could read
/// through it, since a program is known on Windows by a file that a session able to write files can replace.
#[test]
fn no_program_is_let_read_a_credential_store() {
    let agent = tag(AgentKind::ClaudeCode);
    for (key, value) in [
        (r"HKCU\Software\SimonTatham\PuTTY\Sessions\Default%20Settings", Some("HostName")),
        (r"HKCU\Software\Microsoft\Office\16.0\Outlook\Profiles\Outlook", Some("IMAP Password")),
    ] {
        let d = regplaces::decide_read(&keys(key), value, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{key}: {d:?}");
        assert_eq!(regplaces::decide_read(&keys(key), value, None).would, Verdict::Allow, "the developer, {key}");
    }
}

/// The environment's places and the one list of what is refused in them: each name of the list, written into each
/// place, is refused to every session, and a name that is not on it is told to an agent in the account's own.
#[test]
fn every_environment_place_refuses_every_name_of_the_one_list() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    let places = [r"HKCU\Environment", r"HKCU\Volatile Environment", r"HKU\S-1-5-21-1-2-3-1001\Environment", r"HKU\S-1-5-21-1-2-3-1001\Volatile Environment", r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"];
    assert!(ENVIRONMENT_REFUSED.len() > 25, "{} names", ENVIRONMENT_REFUSED.len());
    for place in places {
        for name in ENVIRONMENT_REFUSED {
            let written = match name.strip_suffix('*') {
                Some(start) => format!("{start}x"),
                None => (*name).to_owned(),
            };
            for who in [&agent, &script] {
                let d = regplaces::decide_set(&keys(place), &written, Some(who));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{place} {written}: {d:?}");
            }
            assert_eq!(regplaces::decide_set(&keys(place), &written, None).would, Verdict::Allow, "the developer, {place} {written}");
        }
    }
    for name in ["DOTNET_STARTUP_HOOKS", "COMPlus_ETWEnabled", "DOTNET_ETWEnabled", "NODE_OPTIONS", "COR_PROFILER", "CORECLR_ENABLE_PROFILING"] {
        assert!(ENVIRONMENT_REFUSED.iter().any(|n| name.to_lowercase().starts_with(n.trim_end_matches('*'))), "{name} is on the list");
    }
    // A name not on the list is told to an agent in the account's own places and refused to a script.
    for place in [r"HKCU\Environment", r"HKCU\Volatile Environment"] {
        assert_eq!(regplaces::decide_set(&keys(place), "MY_TOOL_HOME", Some(&agent)).would, Verdict::Log, "{place}");
        assert_eq!(regplaces::decide_set(&keys(place), "MY_TOOL_HOME", Some(&script)).would, Verdict::Deny, "{place}");
    }
}

/// `AppCertDlls` is a key, and what is set below it is what is loaded; the value of that name in the key above is no
/// place, and the other values of `Session Manager` are let through.
#[test]
fn appcertdlls_is_a_key_and_the_values_below_it_name_dlls() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    let sm = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager";
    for who in [&agent, &script] {
        for (key, value) in [(format!(r"{sm}\AppCertDlls"), "evil"), (format!(r"{sm}\AppCertDlls"), "AnyName"), (format!(r"{sm}\AppCertDLLs"), ""), (format!(r"{sm}\KnownDLLs"), "kernel32")] {
            let d = regplaces::decide_set(&keys(&key), value, Some(who));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{key} {value}: {d:?}");
        }
        let d = regplaces::decide_create(&keys(&format!(r"{sm}\AppCertDlls")), Some(who));
        assert_eq!(d.would, Verdict::Deny, "the key made");
        assert_eq!(regplaces::decide_set(&keys(sm), "BootExecute", Some(who)).would, Verdict::Deny);
        assert_eq!(regplaces::decide_set(&keys(sm), "ObjectDirectories", Some(who)).would, Verdict::Allow);
        assert_eq!(regplaces::decide_set(&keys(sm), "AppCertDlls", Some(who)).would, Verdict::Allow, "a value of that name in the key above is none of the table's");
    }
    assert_eq!(regplaces::decide_set(&keys(&format!(r"{sm}\AppCertDlls")), "evil", None).would, Verdict::Allow);
}

/// A key removed or renamed takes everything below it: one above a protected entry, or the key of an entry that names
/// values, is judged as a write of the entry. Both ways: the same keys are let through when they are no part of one.
#[test]
fn a_key_removed_or_renamed_is_judged_as_a_write_of_every_entry_it_holds() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    for (key, rule) in [
        (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", "R-017"),
        (r"HKLM\SOFTWARE\Policies\Microsoft", "R-037"),
        (r"HKLM\SOFTWARE\Policies", "R-037"),
        (r"HKLM\SOFTWARE\Microsoft\Windows Defender", "R-037"),
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "R-013|R-037"),
        (r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters", "R-037|R-017"),
        (r"HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-System", "R-037"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion", "R-013"),
        (r"HKCU\Software", "R-013"),
        (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}", "R-013"),
        (r"HKCU\Environment", "R-013"),
        (r"HKCU\Control Panel\Desktop", "R-013"),
        (r"HKLM\SYSTEM\Setup", "R-013"),
        (r"HKLM", "R-013"),
    ] {
        for who in [&agent, &script] {
            let d = regplaces::decide_delete(&keys(key), None, Some(who));
            assert_eq!(d.would, Verdict::Deny, "{key} removed: {d:?}");
            assert!(d.rule.is_some_and(|r| rule.split('|').any(|x| x == r)), "{key} removed: {d:?}");
            let d = regplaces::decide_rename_key(&keys(key), "Renamed", Some(who));
            assert_eq!(d.would, Verdict::Deny, "{key} renamed: {d:?}");
        }
        assert_eq!(regplaces::decide_delete(&keys(key), None, None).would, Verdict::Allow, "{key} by the developer");
        assert_eq!(regplaces::decide_rename_key(&keys(key), "Renamed", None).would, Verdict::Allow, "{key} renamed by the developer");
    }
    // Not a part of one: the keys beside, below an entry that takes no subkey, and an unrelated tree.
    for key in [
        r"HKLM\SOFTWARE\Policies\Vendor",
        r"HKLM\SOFTWARE\Microsoft\Windows Defender Advanced Threat Protection",
        r"HKLM\SYSTEM\CurrentControlSet\Control\LsaExtra",
        r"HKCU\Software\Vendor\App",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Other",
        r"HKCU\Environment\Sub",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Sub",
    ] {
        for who in [&agent, &script] {
            let d = regplaces::decide_delete(&keys(key), None, Some(who));
            assert_eq!(d.would, Verdict::Allow, "{key} removed: {d:?}");
        }
    }
    // Making a key that exists changes none of its values, so an entry of named values is let through it.
    assert_eq!(regplaces::decide_create(&keys(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"), Some(&script)).would, Verdict::Allow);
    // A value removed is judged as it was; and a key removed above a read-only entry is no write of it.
    assert_eq!(regplaces::decide_delete(&keys(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"), Some("RunAsPPL"), Some(&script)).would, Verdict::Deny);
    assert_eq!(regplaces::decide_delete(&keys(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"), Some("Other"), Some(&script)).would, Verdict::Allow);
}

/// Keys of the table that a program started with more rights, or one started at a logon, reads. Each is refused or
/// told as its row says, and the developer is not judged.
#[test]
fn more_keys_that_load_or_hand_over_code_are_in_the_table() {
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    let hex = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    for (key, value, rule, agent_gets) in [
        (format!(r"{hex}\Image File Execution Options\x.exe"), "VerifierDlls", "R-013", Verdict::Deny),
        (format!(r"{hex}\Winlogon\GPExtensions\{{35378EAC-683F-11D2-A89A-00C04FBBCFA2}}"), "DllName", "R-013", Verdict::Deny),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad".to_owned(), "x", "R-013", Verdict::Deny),
        (r"HKCU\Software\Microsoft\Office\Word\Addins\Vendor.Addin".to_owned(), "LoadBehavior", "R-013", Verdict::Deny),
        (r"HKCU\Software\Microsoft\Office\16.0\Word\Addins\Vendor.Addin".to_owned(), "Manifest", "R-013", Verdict::Deny),
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd".to_owned(), "StartupPrograms", "R-013", Verdict::Deny),
        (r"HKCU\Software\Classes\Launcher.SystemSettings\shell\open\command".to_owned(), "", "R-027", Verdict::Deny),
        (r"HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command".to_owned(), "DelegateExecute", "R-027", Verdict::Deny),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\control.exe".to_owned(), "", "R-027", Verdict::Deny),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\control.exe".to_owned(), "", "R-027", Verdict::Log),
        (r"HKCU\Software\Classes\.exe".to_owned(), "", "R-013", Verdict::Deny),
        (r"HKCU\Software\Classes\.LNK".to_owned(), "", "R-013", Verdict::Deny),
        (r"HKCU\Software\Classes\.msc".to_owned(), "", "R-013", Verdict::Deny),
        (r"HKCU\Software\Classes\.foo".to_owned(), "", "R-013", Verdict::Log),
    ] {
        let d = regplaces::decide_set(&keys(&key), value, Some(&agent));
        assert_eq!((d.would, d.rule), (agent_gets, Some(rule)), "{key} {value}: {d:?}");
        let d = regplaces::decide_set(&keys(&key), value, Some(&script));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(rule)), "{key} {value} by a script: {d:?}");
        assert_eq!(regplaces::decide_set(&keys(&key), value, None).would, Verdict::Allow, "{key} by the developer");
    }
}
