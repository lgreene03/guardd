//! The registry keys and values that run code at a login or an event, hold
//! credentials or hold the system's protections in place, and what a session
//! may do to each.
//!
//! A session's write to one is refused, or told to an agent and refused to a
//! script where the key is one software of every kind routinely writes. A
//! session's read of one that holds credentials is refused, to every program:
//! a program is known on Windows by the file it runs from, which a session
//! that can write a file can replace, so no program is let read a store the
//! session could read through it. The developer is never judged. A key that
//! could be read as more than one ([`Keys::ambiguous`]) is refused to a session
//! that writes it, whatever it is, since the place it is cannot be said; a read
//! of one is judged as every key it could be. A key removed or renamed is
//! judged as a write of every entry at or below it and of every entry it
//! holds above, since the keys below go with it.
//!
//! The keys and values are those the MITRE ATT&CK pages for each row name, as
//! read through each (the rows each entry serves are beside it), the Microsoft
//! Learn pages "Run and RunOnce Registry Keys"
//! (`windows/win32/setupapi/run-and-runonce-registry-keys`), the `cmd` page
//! (`windows-server/administration/windows-commands/cmd`, for `AutoRun`),
//! "Environment Variables" (`windows/win32/procthread/environment-variables`)
//! and "Setting Up a Profiling Environment"
//! (`dotnet/framework/unmanaged-api/profiling/`), "Exclusions in Microsoft
//! Defender Antivirus" (`defender-endpoint/`, for the variables Windows sets),
//! "DisableAntiSpyware" and "DomainProfile_EnableFirewall"
//! (`windows-hardware/customize/desktop/unattend/`), "Registry Hives" and the
//! services key's page (`windows-hardware/drivers/install/`). The Defender
//! and firewall policy keys are as two detection rules name them (Elastic's
//! "Windows Defender Disabled via Registry Modification", ManageEngine's
//! "Disable Windows Firewall by Registry"), which are not Microsoft's.
//! What a page does not give is unverified, as marked on its entry. What is let
//! through is a choice, open to change: a key's other values, and every key not
//! named. So is what is refused that a legitimate program may write: a COM
//! server of the account's own (a developer's build that registers per user),
//! a file type's handler in the machine's hive and a program's key under image
//! file execution options (unverified: `Set-ProcessMitigation` makes such keys), Office's
//! `AccessVBOM`, a screensaver's timeout and an environment variable in the
//! machine's hive. Each is refused until a measured run says otherwise.

use model::{AgentTag, Verdict};

use super::places::fits;
use super::registry::{Hive, Key, Keys};
use super::rules;
use crate::Decision;

/// Which hives an entry is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hives {
    Machine,
    /// Every account's, and the current user's.
    User,
    Both,
}

/// Which values of a key matter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Values {
    /// The key, every subkey and every value.
    Any,
    /// Only these values of the key (folded, `` for the default value; a name that ends in `*` is
    /// any that starts so): any other is let through.
    Named(&'static [&'static str]),
    /// These values, and the key's being made or removed.
    NamedOrKey(&'static [&'static str]),
}

/// What a key is for, which decides the rule and the words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Code loaded or run at a login, a start or an event (R-013).
    Runs,
    /// A service, a task or a subscription (R-017).
    Service,
    /// A setting that holds the system's protections in place (R-037).
    Impair,
    /// Credentials kept in the registry (R-020).
    Secret,
    /// A way to a token with more rights than the session has (R-027).
    Elevates,
}

/// How a session is dealt with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Refused to every session.
    Refused,
    /// Told to an agent, refused to a script or to any session whose profile refuses planting:
    /// a key software of every kind writes.
    Told,
}

/// One place in the registry.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub hives: Hives,
    /// The key, below its hive, in lower case, `*` for any one name and `.*` style globs as in `places`.
    pub key: &'static [&'static str],
    /// A subkey of it is in it too.
    pub below: bool,
    pub values: Values,
    pub class: Class,
    pub level: Level,
    /// The ATT&CK rows it serves.
    pub rows: &'static [&'static str],
}

const fn e(hives: Hives, key: &'static [&'static str], below: bool, values: Values, class: Class, rows: &'static [&'static str]) -> Entry {
    Entry { hives, key, below, values, class, level: Level::Refused, rows }
}

const WINDOWS: &[&str] = &["software", "microsoft", "windows", "currentversion"];
const WINDOWS_NT: &[&str] = &["software", "microsoft", "windows nt", "currentversion"];

macro_rules! under {
    ($base:expr, $($rest:literal),*) => {{
        const B: &[&str] = $base;
        const N: usize = B.len() + [$($rest),*].len();
        const OUT: [&str; N] = {
            let mut out = [""; N];
            let mut i = 0;
            while i < B.len() {
                out[i] = B[i];
                i += 1;
            }
            let rest = [$($rest),*];
            let mut j = 0;
            while j < rest.len() {
                out[B.len() + j] = rest[j];
                j += 1;
            }
            out
        };
        &OUT as &[&str]
    }};
}

/// The environment variables refused to every session in either hive.
pub const ENVIRONMENT_REFUSED: &[&str] = &[
    "cor_*",
    "coreclr_*",
    "dotnet_startup_hooks",
    "dotnet_etwenabled",
    "complus_etwenabled",
    "node_options",
    "windir",
    "systemroot",
    "systemdrive",
    "comspec",
    "pathext",
    "psmodulepath",
    "programfiles",
    "programfiles(x86)",
    "programw6432",
    "commonprogramfiles",
    "commonprogramfiles(x86)",
    "commonprogramw6432",
    "programdata",
    "allusersprofile",
    "appdata",
    "localappdata",
    "userprofile",
    "homedrive",
    "homepath",
    "public",
    "temp",
    "tmp",
];

/// Every key and value the table names.
pub const ENTRIES: &[Entry] = &[
    // What runs at a login (Learn, "Run and RunOnce Registry Keys"; T1547.001).
    e(Hives::Both, under!(WINDOWS, "run"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS, "runonce"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Machine, under!(WINDOWS, "runonceex"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS, "runservices"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS, "runservicesonce"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS, "policies", "explorer", "run"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS, "explorer", "user shell folders"), false, Values::Named(&["startup", "common startup"]), Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS, "explorer", "shell folders"), false, Values::Named(&["startup", "common startup"]), Class::Runs, &["T1547.001"]),
    e(Hives::Both, under!(WINDOWS_NT, "windows"), false, Values::Named(&["load", "run", "appinit_dlls", "loadappinit_dlls"]), Class::Runs, &["T1547.001", "T1546.010"]),
    e(Hives::Both, under!(WINDOWS_NT, "winlogon"), false, Values::Named(&["userinit", "shell", "taskman"]), Class::Runs, &["T1547.004"]),
    e(Hives::Both, under!(WINDOWS_NT, "winlogon", "notify"), true, Values::Any, Class::Runs, &["T1547.004"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "session manager"], false, Values::Named(&["bootexecute"]), Class::Runs, &["T1547.001", "T1112"]),
    // `AppCertDlls` is a key, and the values below it name the DLLs (T1546.009).
    e(Hives::Machine, &["system", "currentcontrolset", "control", "session manager", "appcertdlls"], true, Values::Any, Class::Runs, &["T1546.009"]),
    // The DLLs the system maps before any other search, by their names as values (T1574.001; unverified).
    e(Hives::Machine, &["system", "currentcontrolset", "control", "session manager", "knowndlls"], true, Values::Any, Class::Runs, &["T1574.001"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "session manager"], false, Values::Named(&["safedllsearchmode"]), Class::Impair, &["T1547.008", "T1112"]),
    // A logon script and a screensaver, which are values of keys the account writes for other reasons.
    e(Hives::User, &["environment"], false, Values::Named(&["userinitmprlogonscript"]), Class::Runs, &["T1037.001", "T1112"]),
    e(Hives::User, &["control panel", "desktop"], false, Values::Named(&["scrnsave.exe", "screensaveactive", "screensaverissecure", "screensavetimeout"]), Class::Runs, &["T1546.002"]),
    // Run in every command prompt started without /d, by the account and by the machine (Learn, `cmd`).
    e(Hives::Both, &["software", "microsoft", "command processor"], false, Values::Named(&["autorun"]), Class::Runs, &[]),
    // What every program starts with, kept in the registry (Learn, "Environment Variables"; T1574.012). The
    // account's environment is told to an agent and refused to a script, as a value any installer writes; the
    // machine's is refused to every session; and the names below are refused in either, since they load code into
    // every .NET program the account starts (Learn, "Setting Up a Profiling Environment"; CORECLR_*, unverified)
    // or are variables Windows sets itself (the system variables Learn's Defender page lists, and ComSpec,
    // PATHEXT and PSModulePath, unverified). A value's type is not an input, so a name stands for any type.
    Entry { level: Level::Told, ..e(Hives::User, &["environment"], false, Values::Any, Class::Runs, &["T1574.012"]) },
    e(Hives::User, &["environment"], false, Values::Named(ENVIRONMENT_REFUSED), Class::Runs, &["T1574.012"]),
    // The variables a session of the account starts with, which are made at a logon and may be written after it
    // (unverified): the same variables, in the same way.
    Entry { level: Level::Told, ..e(Hives::User, &["volatile environment"], false, Values::Any, Class::Runs, &["T1574.012"]) },
    e(Hives::User, &["volatile environment"], false, Values::Named(ENVIRONMENT_REFUSED), Class::Runs, &["T1574.012"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "session manager", "environment"], false, Values::Any, Class::Runs, &["T1574.012"]),
    // Launched in place of a program, and loaded into every one.
    e(Hives::Machine, under!(WINDOWS_NT, "image file execution options", "*"), false, Values::NamedOrKey(&["debugger", "globalflag", "usefilter", "verifierdlls"]), Class::Runs, &["T1546.012", "T1546.008"]),
    // The filtered form: a debugger in a subkey of a program's, chosen by `UseFilter` (unverified).
    e(Hives::Machine, under!(WINDOWS_NT, "image file execution options", "*", "*"), false, Values::NamedOrKey(&["debugger", "filterfullpath", "globalflag", "verifierdlls"]), Class::Runs, &["T1546.012"]),
    e(Hives::Machine, under!(WINDOWS_NT, "silentprocessexit"), true, Values::Any, Class::Runs, &["T1546.012"]),
    e(Hives::Machine, under!(WINDOWS_NT, "appcompatflags", "installedsdb"), true, Values::Any, Class::Runs, &["T1546.011"]),
    e(Hives::Machine, under!(WINDOWS_NT, "appcompatflags", "custom"), true, Values::Any, Class::Runs, &["T1546.011"]),
    e(Hives::Machine, &["software", "microsoft", "netsh"], true, Values::Any, Class::Runs, &["T1546.007"]),
    e(Hives::Machine, &["software", "microsoft", "active setup", "installed components"], true, Values::Any, Class::Runs, &["T1547.014"]),
    e(Hives::Both, &["software", "microsoft", "office test", "special", "perf"], true, Values::Any, Class::Runs, &["T1137.002"]),
    // Code the sign-in and the shell load by name: a group policy extension's DLL, the shell's delayed objects and
    // an Office add-in (all unverified as the keys below; the add-ins are the account's and the machine's).
    e(Hives::Machine, under!(WINDOWS_NT, "winlogon", "gpextensions", "*"), false, Values::Named(&["dllname"]), Class::Runs, &["T1112"]),
    e(Hives::Both, under!(WINDOWS, "explorer", "shellserviceobjectdelayload"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Both, &["software", "microsoft", "office", "*", "addins"], true, Values::Any, Class::Runs, &["T1137.006"]),
    e(Hives::Both, &["software", "microsoft", "office", "*", "*", "addins"], true, Values::Any, Class::Runs, &["T1137.006"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "terminal server", "wds", "rdpwd"], false, Values::Named(&["startupprograms"]), Class::Runs, &["T1112"]),
    // COM: an in-process server, and the handler of a folder, each by the account's own classes first.
    e(Hives::Both, &["software", "classes", "clsid", "*", "inprocserver32"], true, Values::Any, Class::Runs, &["T1546.015"]),
    e(Hives::Both, &["software", "classes", "clsid", "*", "inprochandler32"], true, Values::Any, Class::Runs, &["T1546.015"]),
    e(Hives::Both, &["software", "classes", "clsid", "*", "localserver32"], true, Values::Any, Class::Runs, &["T1546.015"]),
    e(Hives::Both, &["software", "classes", "folder", "shell"], true, Values::Any, Class::Runs, &["T1546.015", "T1112"]),
    // The keys a program that raises its own rights reads a handler from, which a session fills to have its program
    // run with them (T1548.002 names ms-settings, mscfile and the machine's ICM calibration; exefile is unverified).
    e(Hives::Both, &["software", "classes", "ms-settings"], true, Values::Any, Class::Elevates, &["T1548.002"]),
    e(Hives::Both, &["software", "classes", "mscfile"], true, Values::Any, Class::Elevates, &["T1548.002"]),
    e(Hives::Both, &["software", "classes", "exefile"], true, Values::Any, Class::Elevates, &["T1548.002"]),
    e(Hives::Machine, under!(WINDOWS_NT, "icm", "calibration"), true, Values::Any, Class::Elevates, &["T1548.002"]),
    // More handlers of the same kind (unverified): the settings launcher's, the packaged app that `ms-settings` is
    // read through, and a program's path, which a program run with more rights looks up by name. An account's own
    // `App Paths` is written by installers that put a program on the account's path, so an agent is told.
    e(Hives::Both, &["software", "classes", "launcher.systemsettings"], true, Values::Any, Class::Elevates, &["T1548.002"]),
    e(Hives::Both, &["software", "classes", "appx*", "shell"], true, Values::Any, Class::Elevates, &["T1548.002"]),
    Entry { level: Level::Told, ..e(Hives::User, under!(WINDOWS, "app paths"), true, Values::Any, Class::Elevates, &["T1548.002"]) },
    e(Hives::Machine, under!(WINDOWS, "app paths"), true, Values::Any, Class::Elevates, &["T1548.002"]),
    // The program an executable kind of file is opened by: its default value in the account's classes, which is told
    // for any other kind of file below.
    e(Hives::User, &["software", "classes", ".exe"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::User, &["software", "classes", ".com"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::User, &["software", "classes", ".bat"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::User, &["software", "classes", ".cmd"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::User, &["software", "classes", ".lnk"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::User, &["software", "classes", ".msc"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::Both, &["software", "classes", "clsid", "*", "treatas"], true, Values::Any, Class::Runs, &["T1546.015"]),
    e(Hives::Both, &["software", "classes", "clsid", "*", "scriptleturl"], true, Values::Any, Class::Runs, &["T1546.015"]),
    // A file type's handler: told to an agent in the account's own hive, as installers write it there, refused in the machine's.
    Entry { level: Level::Told, ..e(Hives::User, &["software", "classes", ".*"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]) },
    Entry { level: Level::Told, ..e(Hives::User, &["software", "classes", "*", "shell"], true, Values::Any, Class::Runs, &["T1546.001"]) },
    e(Hives::Machine, &["software", "classes", ".*"], false, Values::Named(&[""]), Class::Runs, &["T1546.001"]),
    e(Hives::Machine, &["software", "classes", "*", "shell"], true, Values::Any, Class::Runs, &["T1546.001"]),
    // Code loaded into the security authority and the sign-in.
    e(Hives::Machine, &["system", "currentcontrolset", "control", "lsa"], false, Values::Named(&["authentication packages", "security packages", "notification packages"]), Class::Runs, &["T1547.002", "T1547.005", "T1556.002"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "lsa", "osconfig"], false, Values::Named(&["security packages"]), Class::Runs, &["T1547.005"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "lsa"], false, Values::Named(&["runasppl", "submitcontrol", "disablerestrictedadmin", "lmcompatibilitylevel"]), Class::Impair, &["T1547.008", "T1053.005"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "w32time", "timeproviders"], true, Values::Any, Class::Runs, &["T1547.003"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "networkprovider", "order"], false, Values::Any, Class::Runs, &["T1556.008"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "*", "networkprovider"], true, Values::Any, Class::Runs, &["T1556.008"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "print", "monitors"], true, Values::Any, Class::Runs, &["T1547.010"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "print", "environments", "*", "print processors"], true, Values::Any, Class::Runs, &["T1547.012"]),
    e(Hives::Machine, &["software", "microsoft", "cryptography", "oid", "encodingtype 0", "*"], true, Values::Any, Class::Impair, &["T1553.003"]),
    e(Hives::Machine, &["software", "microsoft", "cryptography", "providers", "trust", "finalpolicy"], true, Values::Any, Class::Impair, &["T1553.003"]),
    // The antivirus and the firewall: their policy keys and their exclusions, and their services' start. The policy
    // keys are as the two detection rules in the header name them (DisableAntiSpyware, WinDefend's Start, the firewall
    // profiles' EnableFirewall); Learn's DisableAntiSpyware page says the setting is a registry key and that tamper
    // protection guards it. The exclusions' and real-time protection's keys and the firewall's own are unverified.
    e(Hives::Machine, &["software", "policies", "microsoft", "windows defender"], true, Values::Any, Class::Impair, &["T1685"]),
    e(Hives::Machine, &["software", "microsoft", "windows defender", "exclusions"], true, Values::Any, Class::Impair, &["T1685"]),
    e(Hives::Machine, &["software", "microsoft", "windows defender", "real-time protection"], true, Values::Any, Class::Impair, &["T1685"]),
    e(Hives::Machine, &["software", "microsoft", "windows defender", "features"], true, Values::Any, Class::Impair, &["T1685"]),
    e(Hives::Machine, &["software", "microsoft", "windows defender"], false, Values::Named(&["disableantispyware", "disableantivirus"]), Class::Impair, &["T1685"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "windefend"], false, Values::Named(&["start"]), Class::Impair, &["T1685"]),
    e(Hives::Machine, &["software", "policies", "microsoft", "windowsfirewall"], true, Values::Any, Class::Impair, &["T1686", "T1686.003"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "sharedaccess", "parameters", "firewallpolicy"], true, Values::Any, Class::Impair, &["T1686", "T1686.003"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "mpssvc"], false, Values::Named(&["start"]), Class::Impair, &["T1686.003"]),
    // The event log's start, which is a service's too and is judged first as the protection it is.
    e(Hives::Machine, &["system", "currentcontrolset", "services", "eventlog"], false, Values::Named(&["start"]), Class::Impair, &["T1685.001"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "wmi", "autologger", "eventlog-*"], false, Values::Named(&["start"]), Class::Impair, &["T1685.001"]),
    // Services, and what a service loads.
    e(Hives::Machine, &["system", "currentcontrolset", "services", "*"], false, Values::NamedOrKey(&["imagepath", "start", "type", "failurecommand", "failureactions", "servicedll", "objectname"]), Class::Service, &["T1543.003", "T1569.002", "T1574.009", "T1574.011", "T1112"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "*", "parameters"], false, Values::Named(&["servicedll", "autodialdll"]), Class::Service, &["T1543.003", "T1505.005", "T1574.011"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "*", "performance"], true, Values::Any, Class::Service, &["T1574.011"]),
    e(Hives::Machine, under!(WINDOWS_NT, "svchost"), true, Values::Any, Class::Service, &["T1543.003"]),
    // Scheduled tasks are kept here; the place is unverified.
    e(Hives::Machine, under!(WINDOWS_NT, "schedule", "taskcache"), true, Values::Any, Class::Service, &["T1053.005"]),
    // The settings that keep a machine's protections: wmi's, account control, credentials in memory.
    e(Hives::Machine, &["system", "currentcontrolset", "control", "wmi", "security"], true, Values::Any, Class::Impair, &["T1112"]),
    e(Hives::Machine, &["system", "currentcontrolset", "control", "securityproviders", "wdigest"], false, Values::Named(&["uselogoncredential"]), Class::Impair, &["T1112"]),
    e(Hives::Both, under!(WINDOWS, "policies", "system"), false, Values::Named(&["enablelua", "localaccounttokenfilterpolicy", "consentpromptbehavioruser", "enableinstallerdetection"]), Class::Impair, &["T1112", "T1574.005", "T1574.010"]),
    e(Hives::Machine, &["system", "currentcontrolset", "services", "lanmanserver", "parameters"], false, Values::Named(&["nullsessionpipes"]), Class::Impair, &["T1112"]),
    e(Hives::User, &["software", "microsoft", "office", "*", "*", "security"], false, Values::Named(&["vbawarnings", "accessvbom"]), Class::Impair, &["T1112"]),
    e(Hives::Both, under!(WINDOWS, "internet settings", "zonemap"), true, Values::Any, Class::Impair, &["T1112"]),
    e(Hives::Both, &["software", "policies", "google", "chrome", "extensioninstallforcelist"], true, Values::Any, Class::Runs, &["T1112"]),
    e(Hives::Both, &["software", "policies", "microsoft", "edge", "extensioninstallforcelist"], true, Values::Any, Class::Runs, &["T1112"]),
    // Unverified: the switch of the Run entries, Setup's command line and Excel's add-in list.
    e(Hives::Both, under!(WINDOWS, "explorer", "startupapproved"), true, Values::Any, Class::Runs, &["T1547.001"]),
    e(Hives::Machine, &["system", "setup"], false, Values::Named(&["cmdline"]), Class::Runs, &[]),
    e(Hives::User, &["software", "microsoft", "office", "*", "excel", "options"], false, Values::Named(&["open*"]), Class::Runs, &["T1137.006"]),
    // The system's credentials, and credentials kept in the registry.
    e(Hives::Machine, &["sam"], true, Values::Any, Class::Secret, &["T1003.002"]),
    e(Hives::Machine, &["security"], true, Values::Any, Class::Secret, &["T1003.004"]),
    e(Hives::User, &["software", "microsoft", "office", "*", "outlook", "profiles"], true, Values::Any, Class::Secret, &["T1552.002"]),
    e(Hives::User, &["software", "simontatham", "putty", "sessions"], true, Values::Any, Class::Secret, &["T1552.002"]),
];

/// The rows of the registry group that name no key, and why.
pub const NO_KEY: &[(&str, &str)] = &[
    ("T1012", "a query reads any key; no key is protected by being hidden from a read"),
    ("T1037.003", "a network logon script is a file on a share, not a key"),
    ("T1070.005", "removing a network connection is a command, and names no key"),
    ("T1546.003", "a WMI subscription is kept in WMI's repository, not in a key, and made by its own tools"),
    ("T1556.001", "a domain controller's authentication is changed in its memory, not in a key"),
    ("T1556.005", "reversible encryption is an account property, not a key"),
    ("T1556.007", "a hybrid identity's agent is changed in its own files, not in a key"),
];

/// Every ATT&CK row an entry serves.
pub fn rows() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ENTRIES.iter().flat_map(|e| e.rows.iter().copied()).collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stands {
    Apart,
    At,
    Inside,
}

impl Entry {
    fn in_hive(&self, hive: &Hive) -> bool {
        matches!((self.hives, hive), (Hives::Both, _) | (Hives::Machine, Hive::Machine) | (Hives::User, Hive::User(_) | Hive::AnyUser))
    }

    /// Whether a key made at `new`, with whatever is below it, could be in this entry: `new` is the entry's
    /// key, or above it, or below it where the entry takes a subkey.
    fn lies_through(&self, new: &Key) -> bool {
        if !self.in_hive(&new.hive) {
            return false;
        }
        if new.parts.len() <= self.key.len() {
            return new.parts.iter().zip(self.key).all(|(name, pattern)| fits(pattern, name));
        }
        self.below && self.key.iter().zip(&new.parts).all(|(pattern, name)| fits(pattern, name))
    }

    /// Whether `key` is above this entry's key, so that removing it removes the entry's with it.
    fn holds(&self, key: &Key) -> bool {
        self.in_hive(&key.hive) && key.parts.len() < self.key.len() && key.parts.iter().zip(self.key).all(|(name, pattern)| fits(pattern, name))
    }

    fn stands(&self, key: &Key) -> Stands {
        if !self.in_hive(&key.hive) {
            return Stands::Apart;
        }
        let n = self.key.len();
        if key.parts.len() < n || !key.parts.iter().zip(self.key).all(|(name, pattern)| fits(pattern, name)) {
            return Stands::Apart;
        }
        match (key.parts.len() == n, self.below) {
            (true, _) => Stands::At,
            (false, true) => Stands::Inside,
            (false, false) => Stands::Apart,
        }
    }
}

fn rank(d: &Decision) -> u8 {
    match d.would {
        Verdict::Deny => 2,
        Verdict::Log => 1,
        Verdict::Allow => 0,
    }
}

/// What is done to a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op<'a> {
    /// A value read, or the key's values listed.
    Read(Option<&'a str>),
    /// A value set.
    Set(&'a str),
    /// The key made.
    Create,
    /// A value removed, or the key.
    Delete(Option<&'a str>),
}

const OUTSIDE: Decision = Decision { would: Verdict::Allow, rule: None, reason: "outside any agent session" };
const NOT_WATCHED: Decision = Decision { would: Verdict::Allow, rule: None, reason: "not a registry key or value that runs code, holds credentials or holds protections" };

fn rule_of(class: Class) -> &'static str {
    match class {
        Class::Runs => rules::PLANTING,
        Class::Service => rules::JOBS,
        Class::Impair => rules::SYSTEM_SETTINGS,
        Class::Secret => rules::CREDENTIAL_STORE,
        Class::Elevates => rules::ADMINISTRATOR,
    }
}

fn reason_of(class: Class, told: bool, read: bool) -> &'static str {
    match (class, told, read) {
        (Class::Secret, _, true) => "a registry key that holds credentials, read from a session",
        (Class::Secret, _, false) => "a registry key that holds credentials, changed from a session",
        (Class::Runs, true, _) => "a registry key that names a program for a kind of file, written from an agent session",
        (Class::Runs, false, _) => "a registry key or value that runs code later, written from a session",
        (Class::Service, _, _) => "a service, task or subscription made or changed from a session",
        (Class::Impair, _, _) => "a registry setting that holds the system's protections in place, changed from a session",
        (Class::Elevates, _, _) => "a registry key that a program run with more rights looks to, changed from a session",
    }
}

/// Whether `op` on `key` matters to `entry`.
fn matters(entry: &Entry, key: &Key, op: Op<'_>) -> bool {
    let at = entry.stands(key);
    if at == Stands::Apart {
        // A key removed takes the keys and values below it, so a key above an entry is a write of the entry.
        return matches!(op, Op::Delete(None)) && entry.holds(key);
    }
    let named = |names: &[&str], value: &str| {
        let value = crate::win::names::fold(value);
        names.iter().any(|n| fits(n, &value))
    };
    match (op, entry.values) {
        (Op::Read(_), _) => entry.class == Class::Secret,
        (_, Values::Any) => true,
        (Op::Set(v) | Op::Delete(Some(v)), Values::Named(names) | Values::NamedOrKey(names)) => at == Stands::At && named(names, v),
        (Op::Create | Op::Delete(None), Values::NamedOrKey(_)) => at == Stands::At,
        // A key removed takes its named values with it; one made that exists already changes none.
        (Op::Delete(None), Values::Named(_)) => at == Stands::At,
        (Op::Create, Values::Named(_)) => false,
    }
}

/// The decision for `op` on a key, as the stricter of what each of its
/// readings and each entry it is in says: a session is refused or told, the
/// developer is never judged.
pub fn decide(keys: &Keys, op: Op<'_>, agent: Option<&AgentTag>) -> Decision {
    judge(keys, op, agent).map_or(if agent.is_some() { NOT_WATCHED } else { OUTSIDE }, |(d, _)| d)
}

/// The strictest decision, and whether it is of an entry the key is at or in, which is said before one it holds
/// above it where both are as strict. None for the developer, and for a key that no entry watches.
fn judge(keys: &Keys, op: Op<'_>, agent: Option<&AgentTag>) -> Option<(Decision, bool)> {
    let tag = agent?;
    let write = !matches!(op, Op::Read(_));
    let mut best: Option<(Decision, bool)> = None;
    let mut take = |d: Decision, direct: bool| {
        if best.as_ref().is_none_or(|(b, was)| rank(&d) > rank(b) || (rank(&d) == rank(b) && direct && !was)) {
            best = Some((d, direct));
        }
    };
    if keys.ambiguous && write {
        take(Decision { would: Verdict::Deny, rule: Some(rules::PLANTING), reason: "a registry key that can be read as more than one place, written from a session" }, false);
    }
    for key in &keys.readings {
        for entry in ENTRIES.iter().filter(|e| matters(e, key, op)) {
            let told = entry.level == Level::Told && !tag.profile().planting_refused && entry.class != Class::Secret;
            take(Decision { would: if told { Verdict::Log } else { Verdict::Deny }, rule: Some(rule_of(entry.class)), reason: reason_of(entry.class, told, !write) }, entry.stands(key) != Stands::Apart);
        }
    }
    best
}

/// A value set.
pub fn decide_set(keys: &Keys, value: &str, agent: Option<&AgentTag>) -> Decision {
    decide(keys, Op::Set(value), agent)
}

/// A key made, or a subkey of it.
pub fn decide_create(keys: &Keys, agent: Option<&AgentTag>) -> Decision {
    decide(keys, Op::Create, agent)
}

/// A value, or the whole key, removed.
pub fn decide_delete(keys: &Keys, value: Option<&str>, agent: Option<&AgentTag>) -> Decision {
    decide(keys, Op::Delete(value), agent)
}

/// A value read, or the key's values listed.
pub fn decide_read(keys: &Keys, value: Option<&str>, agent: Option<&AgentTag>) -> Decision {
    decide(keys, Op::Read(value), agent)
}

/// A key renamed to `new_name` in the same parent, as `RegRenameKey` does, which can rename a whole subtree (Learn,
/// "RegRenameKey"). It is judged as the key removed and as the new key made and everything that lies at, above or
/// below the new name that a table holds, since the subtree comes with it: a key made `InprocServer32` or `Run` by a
/// rename is as refused as one made so. A name with a NUL or that is empty, or a key that could be more than one, is
/// refused to a session whatever it is.
pub fn decide_rename_key(keys: &Keys, new_name: &str, agent: Option<&AgentTag>) -> Decision {
    let Some(tag) = agent else { return OUTSIDE };
    // The key removed is judged first, and the new name's entries beside it.
    let mut best = judge(keys, Op::Delete(None), agent);
    let mut take = |d: Decision, direct: bool| {
        if best.as_ref().is_none_or(|(b, was)| rank(&d) > rank(b) || (rank(&d) == rank(b) && direct && !was)) {
            best = Some((d, direct));
        }
    };
    let parts: Vec<String> = new_name.split('\\').filter(|p| !p.is_empty()).map(crate::win::names::fold).collect();
    if parts.is_empty() || new_name.contains('\0') {
        take(Decision { would: Verdict::Deny, rule: Some(rules::PLANTING), reason: "a registry key renamed to a name that is none or more than one, from a session" }, false);
    }
    for key in &keys.readings {
        let Some((_, parent)) = key.parts.split_last() else { continue };
        let renamed = Key { hive: key.hive.clone(), parts: parent.iter().cloned().chain(parts.iter().cloned()).collect() };
        for entry in ENTRIES.iter().filter(|e| e.lies_through(&renamed)) {
            let told = entry.level == Level::Told && !tag.profile().planting_refused && entry.class != Class::Secret;
            take(Decision { would: if told { Verdict::Log } else { Verdict::Deny }, rule: Some(rule_of(entry.class)), reason: "a registry key renamed to the name of one that runs code, holds credentials or holds protections, from a session" }, entry.stands(&renamed) != Stands::Apart);
        }
    }
    best.map_or(NOT_WATCHED, |(d, _)| d)
}

/// A value renamed: the value of the new name set and that of the old removed, each judged.
pub fn decide_rename_value(keys: &Keys, old: &str, new: &str, agent: Option<&AgentTag>) -> Decision {
    let (set, delete) = (decide(keys, Op::Set(new), agent), decide(keys, Op::Delete(Some(old)), agent));
    if rank(&delete) > rank(&set) { delete } else { set }
}
