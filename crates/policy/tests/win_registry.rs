//! The registry model: every spelling of a key is the key, and a name that
//! could be more than one key is each of them.

use policy::win::registry::{Hive, Key, MAX_READINGS, parse};

/// The pages the rules come from, under learn.microsoft.com/en-us/.
const HIVES: &str = "windows/win32/sysinfo/registry-hives";
const WOW64: &str = "windows/win32/winprog64/shared-registry-keys";
const LIMITS: &str = "windows/win32/sysinfo/registry-element-size-limits";
const SERVICES: &str = "windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree";
const UNVERIFIED: &str = "unverified";

const SID: &str = "S-1-5-21-1-2-3-1001";

fn machine(parts: &[&str]) -> Key {
    Key { hive: Hive::Machine, parts: parts.iter().map(|p| (*p).to_owned()).collect() }
}

fn user(sid: &str, parts: &[&str]) -> Key {
    Key { hive: Hive::User(sid.to_ascii_lowercase()), parts: parts.iter().map(|p| (*p).to_owned()).collect() }
}

struct Row {
    spelling: &'static str,
    /// The key it is, among the keys it could be.
    is: Key,
    source: String,
}

fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    let mut add = |spelling: &'static str, is: Key, page: &str, rule: &str| rows.push(Row { spelling, is, source: format!("{page}: {rule}") });
    let run = || machine(&["software", "microsoft", "windows", "currentversion", "run"]);
    // The machine's hive, by every name.
    for (s, page, rule) in [
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", HIVES, "HKEY_LOCAL_MACHINE"),
        (r"hklm\software\microsoft\windows\currentversion\run", HIVES, "key names are not case sensitive"),
        (r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", HIVES, "HKEY_LOCAL_MACHINE"),
        (r"hkey_local_machine\Software\MICROSOFT\Windows\CurrentVersion\RUN", HIVES, "key names are not case sensitive"),
        (r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "PowerShell's provider path"),
        (r"HKLM:SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "PowerShell's provider path"),
        (r"Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "PowerShell's provider path"),
        (r"registry::hklm\software\microsoft\windows\currentversion\run", UNVERIFIED, "PowerShell's provider path"),
        (r"Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "PowerShell's provider-qualified path"),
        (r"microsoft.powershell.core\registry::hklm\software\microsoft\windows\currentversion\run", UNVERIFIED, "PowerShell's provider-qualified path, in any case"),
        (r"Microsoft.PowerShell.Core\Registry::HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "PowerShell's provider-qualified path"),
        (r"\\localhost\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "reg.exe's remote form, read as this machine's"),
        (r"\\DEVBOX\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "reg.exe's remote form, read as this machine's whoever the host is"),
        (r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "windows-hardware/drivers/ddi/wdm/nf-wdm-cmcallbackgetkeyobjectid", "the native name of HKEY_LOCAL_MACHINE is \\Registry\\Machine"),
        (r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Run", "windows-hardware/drivers/ddi/wdm/nf-wdm-cmcallbackgetkeyobjectid", "the native name, in any case"),
        (r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", WOW64, "Wow6432Node, the redirected location of a 32-bit process's SOFTWARE"),
        (r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432NODE\Microsoft\Windows\CurrentVersion\Run", WOW64, "Wow6432Node and case"),
        (r"\REGISTRY\MACHINE\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", WOW64, "Wow6432Node, by the native name"),
    ] {
        add(s, run(), page, rule);
    }
    // The same key with something that makes it ambiguous in a way that still is it.
    add(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\", run(), LIMITS, "a key name has no backslash in it: a trailing one names no key");
    add(r"HKLM\SOFTWARE\\Microsoft\Windows\CurrentVersion\Run", run(), LIMITS, "a key name has no backslash in it: an empty one names no key");
    add("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\0x", run(), UNVERIFIED, "a NUL cuts a name for the Win32 layer");
    // The account's hive, and the current user's.
    let hkcu_run = || user(SID, &["software", "microsoft", "windows", "currentversion", "run"]);
    for (s, page, rule) in [
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", WOW64, "HKEY_CURRENT_USER is a link to HKEY_USERS\\[SID]"),
        (r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run", WOW64, "HKEY_CURRENT_USER is a link to HKEY_USERS\\[SID]"),
        (r"hkcu:\software\microsoft\windows\currentversion\run", UNVERIFIED, "PowerShell's provider path"),
        (r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run", HIVES, "user profile hives are under HKEY_USERS"),
        (r"HKEY_USERS\s-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", HIVES, "user profile hives are under HKEY_USERS"),
        (r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "the native name of HKEY_USERS"),
        (r"\registry\user\s-1-5-21-1-2-3-1001\software\microsoft\windows\currentversion\run", UNVERIFIED, "the native name of HKEY_USERS"),
        (r"HKU\S-1-5-21-1-2-3-1001\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", WOW64, "Wow6432Node"),
    ] {
        add(s, hkcu_run(), page, rule);
    }
    // HKEY_CLASSES_ROOT is both classes keys, and the account's is also its own `_Classes` hive.
    let clsid = |k: fn(&[&str]) -> Key| k(&["software", "classes", "clsid", "{42aedc87-2188-41fd-b9a3-0c966feabec1}", "inprocserver32"]);
    let user_clsid = || user(SID, &["software", "classes", "clsid", "{42aedc87-2188-41fd-b9a3-0c966feabec1}", "inprocserver32"]);
    for (s, page, rule) in [
        (r"HKCR\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "HKEY_CLASSES_ROOT is a merged view"),
        (r"HKEY_CLASSES_ROOT\CLSID\{42AEDC87-2188-41FD-B9A3-0C966FEABEC1}\InprocServer32", WOW64, "HKEY_CLASSES_ROOT is a merged view"),
        (r"HKLM\SOFTWARE\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes"),
        (r"HKLM\SOFTWARE\Wow6432Node\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "Wow6432Node\\Classes is linked to Classes\\Wow6432Node"),
        (r"HKLM\SOFTWARE\Classes\Wow6432Node\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "Classes\\Wow6432Node"),
    ] {
        add(s, clsid(machine), page, rule);
    }
    for (s, page, rule) in [
        (r"HKCR\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "HKEY_CLASSES_ROOT is a merged view"),
        (r"HKCU\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "HKEY_CURRENT_USER\\SOFTWARE\\Classes"),
        (r"HKU\S-1-5-21-1-2-3-1001_Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "HKEY_USERS\\[SID]\\SOFTWARE\\Classes is a link to HKEY_USERS\\[SID]_Classes"),
        (r"HKEY_USERS\s-1-5-21-1-2-3-1001_CLASSES\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "the _Classes hive, in any case"),
        (r"HKU\S-1-5-21-1-2-3-1001\Software\Classes\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "HKEY_USERS\\[SID]\\SOFTWARE\\Classes"),
        (r"HKCU\Software\Classes\Wow6432Node\CLSID\{42aedc87-2188-41fd-b9a3-0c966feabec1}\InprocServer32", WOW64, "Classes\\Wow6432Node"),
    ] {
        add(s, user_clsid(), page, rule);
    }
    // A control set, by its number and as the current one.
    let service = || machine(&["system", "currentcontrolset", "services", "exampleservice", "imagepath"]);
    for (s, page, rule) in [
        (r"HKLM\SYSTEM\CurrentControlSet\Services\ExampleService\ImagePath", SERVICES, "HKLM\\SYSTEM\\CurrentControlSet\\Services"),
        (r"HKLM\SYSTEM\ControlSet001\Services\ExampleService\ImagePath", UNVERIFIED, "ControlSet001 is the current control set"),
        (r"HKLM\SYSTEM\ControlSet002\Services\ExampleService\ImagePath", UNVERIFIED, "ControlSet002 may be the current control set"),
        (r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\ExampleService\ImagePath", UNVERIFIED, "ControlSet001, by the native name"),
        (r"hklm\system\CONTROLSET003\services\exampleservice\imagepath", UNVERIFIED, "ControlSet003, in any case"),
    ] {
        add(s, service(), page, rule);
    }
    // PowerShell's provider path takes a slash as a separator, and a command line may begin with white space or
    // with backslashes the host's name would be between.
    for (s, page, rule) in [
        (r"HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Run", UNVERIFIED, "PowerShell's provider path, with slashes"),
        (r"Registry::HKEY_LOCAL_MACHINE/SOFTWARE/Microsoft/Windows/CurrentVersion/Run", UNVERIFIED, "PowerShell's provider path, with slashes"),
        (r"\\\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "reg.exe's remote form with no host, read as the key"),
        (r" HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "white space before the hive, read as none"),
        ("\tHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", UNVERIFIED, "white space before the hive, read as none"),
        (r" \REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "white space before a native name, read as none"),
        (r"  \\localhost\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", UNVERIFIED, "white space before a remote form, read as none"),
    ] {
        add(s, run(), page, rule);
    }
    for (s, page, rule) in [
        (r"HKCU:/Software/Microsoft/Windows/CurrentVersion/Run", UNVERIFIED, "PowerShell's provider path, with slashes"),
        (r"HKEY_CURRENT_USER/Software/Microsoft/Windows/CurrentVersion/Run", UNVERIFIED, "PowerShell's provider path, with slashes"),
        (r"  hkcu:\software\microsoft\windows\currentversion\run", UNVERIFIED, "white space before the hive, read as none"),
    ] {
        add(s, hkcu_run(), page, rule);
    }
    add(r"HKEY_CURRENT_USER_LOCAL_SETTINGS\Software\Fonts", user(SID, &["software", "classes", "local settings", "software", "fonts"]), "windows/win32/sysinfo/predefined-keys", "HKEY_CURRENT_USER_LOCAL_SETTINGS is the account's Software\\Classes\\Local Settings (unverified as a name a command takes)");
    add(r"HKCC\Software\Fonts", machine(&["system", "currentcontrolset", "hardware profiles", "current", "software", "fonts"]), UNVERIFIED, "HKEY_CURRENT_CONFIG is the current hardware profile");
    add(r"HKEY_CURRENT_CONFIG\Software\Fonts", machine(&["system", "currentcontrolset", "hardware profiles", "current", "software", "fonts"]), UNVERIFIED, "HKEY_CURRENT_CONFIG is the current hardware profile");
    rows
}

#[test]
fn every_spelling_of_a_key_is_the_key() {
    let rows = rows();
    for r in &rows {
        let keys = parse(r.spelling, Some(SID), false);
        assert!(keys.is(&r.is), "{:?} ({}) should be {:?}; it is {:?}", r.spelling, r.source, r.is, keys.readings);
        assert!(keys.readings.len() <= MAX_READINGS);
    }
    assert!(rows.len() >= 40, "{} spellings", rows.len());
    // A spelling no page shows is kept, and says what it takes for.
    let unverified: Vec<&Row> = rows.iter().filter(|r| r.source.starts_with(UNVERIFIED)).collect();
    assert!(!unverified.is_empty() && unverified.iter().all(|r| r.source.len() > UNVERIFIED.len() + 10), "{} spellings no page shows", unverified.len());
}

#[test]
fn a_key_with_no_hive_or_account_is_no_other_key() {
    let run = machine(&["software", "microsoft", "windows", "currentversion", "run"]);
    for not in [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Sub",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run2",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKU\S-1-5-21-9-9-9-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SYSTEM\CurrentControlSet\Run",
        r"HKLM\SOFTWARE\Microsoft\Wow6432Node\Windows\CurrentVersion\Run",
    ] {
        assert!(!parse(not, Some(SID), false).is(&run), "{not}");
    }
    // The account's keys are not the machine's, and another account's are not this one's.
    let mine = user(SID, &["software", "run"]);
    assert!(parse(r"HKCU\Software\Run", Some(SID), false).is(&mine));
    assert!(!parse(r"HKCU\Software\Run", Some("S-1-5-21-1-2-3-1002"), false).is(&mine));
    assert!(!parse(r"HKLM\Software\Run", Some(SID), false).is(&mine));
    // With no account known, the current user's hive could be any.
    assert!(parse(r"HKCU\Software\Run", None, false).is(&mine));
    assert!(parse(r"HKCU\Software\Run", None, false).is(&user("S-1-5-21-1-2-3-1002", &["software", "run"])));
    // Not a key.
    for none in ["", r"Software\Microsoft", r"C:\Users\x", r"HKLMX\Software", "HKEY_USERS", r"HKEY_USERS\", r"\REGISTRY", r"\REGISTRY\OTHER\x", r"\Device\x", r"HK\x"] {
        assert!(parse(none, Some(SID), false).readings.is_empty(), "{none:?}");
    }
}

#[test]
fn a_name_that_could_be_more_than_one_key_is_each_of_them() {
    let run = machine(&["software", "run"]);
    // A NUL ends the name for one layer and not for the other.
    let nul = parse("HKLM\\Software\\Run\0Hidden\\Sub", None, false);
    assert!(nul.ambiguous);
    assert!(nul.is(&run), "the Win32 layer sees Run: {:?}", nul.readings);
    assert!(nul.readings.iter().any(|k| k.parts == ["software".to_owned(), "run\0hidden".to_owned(), "sub".to_owned()]), "the native layer sees a name with a NUL in it: {:?}", nul.readings);
    // A NUL anywhere makes it so, in the hive's name too.
    assert!(parse("HK\0LM\\Software\\Run", None, false).ambiguous);
    // An empty component, a trailing backslash, a link.
    assert!(parse(r"HKLM\Software\\Run", None, false).ambiguous);
    assert!(parse(r"HKLM\Software\Run\", None, false).ambiguous);
    let linked = parse(r"HKLM\Software\Run", None, true);
    assert!(linked.ambiguous && linked.is(&run), "a link is the key it is named by, and ambiguous");
    // An ordinary name is not.
    for plain in [r"HKLM\Software\Run", r"HKLM\", r"HKLM", r"hku\s-1-5-21-1-2-3-1001_classes\clsid", r"\REGISTRY\MACHINE\Software"] {
        assert!(!parse(plain, Some(SID), false).ambiguous, "{plain}");
    }
}

#[test]
fn a_key_written_out_is_read_as_itself() {
    let mut checked = 0;
    for r in rows() {
        for k in parse(r.spelling, Some(SID), false).readings {
            let again = parse(&k.render(), None, false);
            assert!(again.is(&k), "{} written out as {:?}", r.spelling, k.render());
            let rendered = k.render();
            assert!(again.ambiguous == rendered.contains('\0') || (rendered.contains('/') && !rendered.contains('\0')), "only a name with a NUL, or one a slash makes a second separator in, is ambiguous: {rendered:?}");
            checked += 1;
        }
    }
    assert!(checked > 50, "{checked}");
}

/// The work is bounded by the string, on a name of any length.
#[test]
fn work_is_bounded_on_long_and_hostile_names() {
    let started = std::time::Instant::now();
    let long = format!(r"HKLM\{}", "a".repeat(32_767));
    let deep = format!(r"HKLM\{}", r"a\".repeat(16_000));
    let wow = format!(r"HKLM\SOFTWARE\{}", r"Wow6432Node\Classes\".repeat(5_000));
    let nuls = format!("HKLM\\{}", "a\0\\".repeat(10_000));
    for s in [long, deep, wow, nuls] {
        let keys = parse(&s, Some(SID), false);
        assert!(keys.readings.len() <= MAX_READINGS);
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
}

/// `SID_Classes` is an account's classes hive, once: a name that ends in it
/// twice is the hive of a name that ends in it once, and written out it is
/// read as itself.
#[test]
fn a_name_that_ends_in_classes_twice_is_not_the_classes_hive_of_another() {
    let k = parse(r"HKU\S-1-5-21-1-2-3-1001_classes_classes\Software\x", None, false);
    assert_eq!(k.readings.len(), 1, "{:?}", k.readings);
    assert_eq!(k.readings[0], user("S-1-5-21-1-2-3-1001_classes_classes", &["software", "x"]));
    assert!(parse(&k.readings[0].render(), None, false).is(&k.readings[0]));
    // Once is the hive.
    let once = parse(r"HKU\S-1-5-21-1-2-3-1001_classes\x", None, false);
    assert_eq!(once.readings[0], user("S-1-5-21-1-2-3-1001", &["software", "classes", "x"]));
    // A name that is no SID is not an account's.
    assert_eq!(parse(r"HKU\other_classes\x", None, false).readings[0], user("other_classes", &["x"]));
    assert_eq!(parse(r"HKU\.DEFAULT_Classes\x", None, false).readings[0], user(".default", &["software", "classes", "x"]));
}

/// A string longer than any key is not read, and writes to it are refused to a session.
#[test]
fn a_string_longer_than_any_key_is_read_as_none_and_ambiguous() {
    let started = std::time::Instant::now();
    let big = format!(r"HKCU\{}", r"a\".repeat(5_000_000));
    let keys = parse(&big, Some(SID), false);
    assert!(keys.readings.is_empty() && keys.ambiguous);
    let edge = format!(r"HKCU\{}", "a".repeat(policy::win::registry::MAX_INPUT - 5));
    let keys = parse(&edge, Some(SID), false);
    assert!(!keys.readings.is_empty() && !keys.ambiguous, "a string at the limit is read");
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "{:?}", started.elapsed());
}

/// A tree is at most 512 levels deep: a key of more names no key and is ambiguous, whatever else it says.
#[test]
fn a_key_of_more_levels_than_a_tree_has_is_read_as_none_and_ambiguous() {
    let deep = |n: usize| format!(r"HKLM\SOFTWARE\{}", vec!["a"; n].join(r"\"));
    let keys = parse(&deep(600), Some(SID), false);
    assert!(keys.readings.is_empty() && keys.ambiguous, "600 levels");
    let keys = parse(&deep(500), Some(SID), false);
    assert!(keys.readings.len() == 1 && !keys.ambiguous, "500 levels");
    assert_eq!(keys.readings[0].parts.len(), 501, "software and the 500");
}
