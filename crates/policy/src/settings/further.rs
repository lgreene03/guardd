//! More of macOS's own programs that change the machine's settings (R-037):
//! its boot policy and firmware password, kernel and system extensions,
//! startup disk, update checks, audit, privacy choices, background items,
//! network shares and routes. Each form is from the program's own usage or
//! manual on macOS 26; every signing identifier is as `codesign -dv` gives it
//! there. `scutil` and `route` with no command take theirs from standard
//! input, which no exec shows: a known limit.

/// A program of the table, by its place in it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Further(&'static Program);

struct Program {
    path: &'static str,
    id: &'static str,
    /// What a block names it by.
    name: &'static str,
    /// Whether its arguments, argv[0] first, change a setting.
    changes: fn(&[String]) -> bool,
    reason: &'static str,
}

impl PartialEq for Program {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for Program {}

impl std::fmt::Debug for Further {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.name)
    }
}

impl Further {
    /// The program an exec runs, by its path or by `signed`, its signing
    /// identifier where it is Apple's own.
    pub(super) fn of(path: &str, signed: Option<&str>) -> Option<Self> {
        PROGRAMS.iter().find(|p| crate::same_path(path, p.path) || signed == Some(p.id)).map(Self)
    }

    pub fn name(self) -> &'static str {
        self.0.name
    }

    pub(super) fn changes(self, args: &[String]) -> bool {
        (self.0.changes)(args)
    }

    pub(super) fn reason(self) -> &'static str {
        self.0.reason
    }

    /// Every program of the table.
    pub fn all() -> impl Iterator<Item = Self> {
        PROGRAMS.iter().map(Self)
    }

    /// Where the table's program is kept.
    pub fn path(self) -> &'static str {
        self.0.path
    }
}

const KEXT: &str = "a kernel extension loaded or unloaded from a session";

static PROGRAMS: [Program; 20] = [
    Program { path: "/usr/sbin/systemsetup", id: "com.apple.systemsetup", name: "systemsetup", changes: systemsetup, reason: "the machine's settings changed with systemsetup from a session" },
    Program { path: "/usr/bin/bputil", id: "com.apple.bputil", name: "bputil", changes: bputil, reason: "the boot security policy changed with bputil from a session" },
    Program { path: "/usr/sbin/firmwarepasswd", id: "com.apple.firmwarepasswd", name: "firmwarepasswd", changes: firmwarepasswd, reason: "the firmware password changed with firmwarepasswd from a session" },
    Program { path: "/usr/sbin/bless", id: "com.apple.bless", name: "bless", changes: bless, reason: "the startup disk changed with bless from a session" },
    Program { path: "/usr/bin/kmutil", id: "com.apple.kmutil", name: "kmutil", changes: kmutil, reason: "the kernel's extensions or boot objects changed with kmutil from a session" },
    Program { path: "/sbin/kextload", id: "com.apple.kextload", name: "kextload", changes: names_anything, reason: KEXT },
    Program { path: "/sbin/kextunload", id: "com.apple.kextunload", name: "kextunload", changes: names_anything, reason: KEXT },
    Program { path: "/usr/bin/kextutil", id: "com.apple.kextutil", name: "kextutil", changes: kextutil, reason: KEXT },
    Program { path: "/usr/bin/systemextensionsctl", id: "com.apple.systemextensionsctl", name: "systemextensionsctl", changes: systemextensionsctl, reason: "system extensions removed or their checks loosened with systemextensionsctl from a session" },
    Program { path: "/usr/sbin/softwareupdate", id: "com.apple.softwareupdate", name: "softwareupdate", changes: softwareupdate, reason: "the system's update checks changed with softwareupdate from a session" },
    Program { path: "/usr/bin/tccutil", id: "com.apple.tccutil", name: "tccutil", changes: tccutil, reason: "every app's privacy choices, or Guard's own, reset with tccutil from a session" },
    Program { path: "/usr/bin/sfltool", id: "com.apple.sfltool", name: "sfltool", changes: sfltool, reason: "the background items or shared lists reset with sfltool from a session" },
    Program { path: "/usr/sbin/DevToolsSecurity", id: "com.apple.dt.SamplingTools.DevToolsSecurity", name: "DevToolsSecurity", changes: dev_tools_security, reason: "the debugging policy changed with DevToolsSecurity from a session" },
    Program { path: "/usr/bin/automationmodetool", id: "com.apple.dt.automationmodetool", name: "automationmodetool", changes: automationmodetool, reason: "the authentication for automation changed with automationmodetool from a session" },
    Program { path: "/usr/sbin/audit", id: "com.apple.audit", name: "audit", changes: audit, reason: "the audit system changed with audit from a session" },
    Program { path: "/usr/sbin/scutil", id: "com.apple.scutil", name: "scutil", changes: scutil, reason: "the network settings changed with scutil from a session" },
    Program { path: "/usr/sbin/scselect", id: "com.apple.scselect", name: "scselect", changes: scselect, reason: "the network location changed with scselect from a session" },
    Program { path: "/usr/sbin/ipconfig", id: "com.apple.ipconfig", name: "ipconfig", changes: ipconfig, reason: "the network settings changed with ipconfig from a session" },
    Program { path: "/sbin/route", id: "com.apple.route", name: "route", changes: route, reason: "the machine's routes changed with route from a session" },
    Program { path: "/usr/sbin/sharing", id: "com.apple.sharing", name: "sharing", changes: sharing, reason: "a folder shared on the network, or a share changed, with sharing from a session" },
];

/// The options and words after argv[0].
fn given(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter().skip(1).map(String::as_str)
}

/// The first word that is no option, in lower case.
fn verb(args: &[String]) -> String {
    given(args).find(|a| !a.starts_with('-')).unwrap_or_default().to_ascii_lowercase()
}

/// An option's name in lower case, its dashes and any `=value` taken off.
fn option(a: &str) -> Option<String> {
    let name = a.strip_prefix('-')?.trim_start_matches('-');
    Some(name.split('=').next().unwrap_or_default().to_ascii_lowercase())
}

/// Whether `a` is the long option `name`, or a beginning of it no shorter
/// than `least`, which getopt_long takes for it.
fn long(a: &str, name: &str, least: usize) -> bool {
    a.starts_with("--") && option(a).is_some_and(|o| o.len() >= least && name.starts_with(&o))
}

/// Every option but the ones that get, list or print is a change.
fn systemsetup(args: &[String]) -> bool {
    given(args).filter_map(option).any(|o| !["get", "list", "print", "version", "help"].iter().any(|r| o.starts_with(r)))
}

/// Every option but those that display the policies, choose the volume or
/// the account, or shape the output is a change.
fn bputil(args: &[String]) -> bool {
    let mut rest = given(args);
    while let Some(a) = rest.next() {
        if let Some(name) = a.strip_prefix("--") {
            match name.split('=').next().unwrap_or_default() {
                "username" | "password" | "vuid" if !name.contains('=') => drop(rest.next()),
                "username" | "password" | "vuid" | "display-policy" | "display-all-policies" | "json" | "debug-logging" | "help" => {}
                _ => return true,
            }
        } else if let Some(cluster) = a.strip_prefix('-') {
            for (at, c) in cluster.char_indices() {
                match c {
                    'd' | 'e' | 'j' | 'l' | 'h' => {}
                    'u' | 'p' | 'v' => {
                        if at + 1 == cluster.len() {
                            rest.next();
                        }
                        break;
                    }
                    _ => return true,
                }
            }
        }
    }
    false
}

fn firmwarepasswd(args: &[String]) -> bool {
    given(args).filter_map(option).any(|o| !["h", "help", "?", "mode", "check", "verify"].contains(&o.as_str()))
}

/// A folder blessed on a mounted volume, and nothing said of the startup
/// disk, is how a disk image that opens its own window is made.
fn bless(args: &[String]) -> bool {
    let mounted = |a: &str| (a.starts_with('-') && !a.contains('=')) || (a.starts_with("/Volumes/") && !a.split('/').any(|c| c == ".."));
    if given(args).all(mounted) && given(args).filter_map(option).all(|o| ["folder", "openfolder"].contains(&o.as_str())) {
        return false;
    }
    given(args).filter_map(option).any(|o| !["info", "getboot", "plist", "quiet", "verbose", "version", "help"].contains(&o.as_str()))
}

fn kmutil(args: &[String]) -> bool {
    ["load", "unload", "configure-boot", "trigger-panic-medic", "clear-staging", "rebuild", "create", "install"].contains(&verb(args).as_str())
}

/// `kextload` and `kextunload` do nothing else than what they are named for.
fn names_anything(args: &[String]) -> bool {
    given(args).any(|a| !matches!(a, "-h" | "-help" | "--help"))
}

/// `kextutil` loads what it is given but for `-n`, `-no-load`, which is taken
/// only as its first argument, where no option's value can stand.
fn kextutil(args: &[String]) -> bool {
    names_anything(args) && !given(args).next().is_some_and(|a| matches!(a, "-n" | "-no-load"))
}

/// `developer` with no word after it says whether it is on.
fn systemextensionsctl(args: &[String]) -> bool {
    match verb(args).as_str() {
        "reset" | "uninstall" | "gc" => true,
        "developer" => given(args).filter(|a| !a.starts_with('-')).nth(1).is_some(),
        _ => false,
    }
}

/// Its automatic check turned off, an update ignored, or another catalogue
/// asked for updates. An update looked for or installed is neither.
fn softwareupdate(args: &[String]) -> bool {
    let schedules = given(args).any(|a| long(a, "schedule", 2));
    let off = given(args).any(|a| ["off", "no", "false", "0"].contains(&a.rsplit('=').next().unwrap_or_default().to_ascii_lowercase().as_str()));
    (schedules && off) || given(args).any(|a| long(a, "ignore", 2) || long(a, "set-catalog", 2) || long(a, "clear-catalog", 2))
}

/// What each of Guard's own bundles is named below, in lower case: the second
/// is `guardd`'s, a stand-in until the product has a name of its own.
const GUARDS_OWN: [&str; 2] = ["local.guard", "org.example.guard"];

fn guards_own(id: &str) -> bool {
    GUARDS_OWN.iter().any(|own| id.strip_prefix(own).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')))
}

/// A service reset with no app named is reset for every app, Guard's own and
/// any other security tool's among them; an app's own is a developer's work,
/// but Guard's own bundles', `guardd`'s among them.
fn tccutil(args: &[String]) -> bool {
    let words = given(args).filter(|a| !a.starts_with('-')).count();
    verb(args) == "reset" && (words < 3 || given(args).any(|a| guards_own(&a.trim().to_ascii_lowercase())))
}

fn sfltool(args: &[String]) -> bool {
    ["resetbtm", "clear", "resetlist"].contains(&verb(args).as_str())
}

/// With no argument it enables developer mode.
fn dev_tools_security(args: &[String]) -> bool {
    !given(args).next().and_then(option).is_some_and(|o| matches!(o.as_str(), "status" | "h" | "help"))
}

fn automationmodetool(args: &[String]) -> bool {
    !["", "help"].contains(&verb(args).as_str())
}

/// Its `-c` alone only asks.
fn audit(args: &[String]) -> bool {
    given(args).filter_map(|a| a.strip_prefix('-')).any(|o| o.chars().any(|c| c != 'c'))
}

/// A name set, new interfaces allowed while locked, or a VPN started,
/// stopped or changed.
fn scutil(args: &[String]) -> bool {
    let mut rest = given(args);
    while let Some(a) = rest.next() {
        if long(a, "set", 1) || long(a, "allow-new-interfaces", 1) {
            return true;
        }
        if long(a, "nc", 2) {
            let command = a.split_once('=').map(|(_, c)| c).or_else(|| rest.next()).unwrap_or_default().to_ascii_lowercase();
            return !["", "list", "status", "show", "statistics", "help"].contains(&command.as_str());
        }
    }
    false
}

fn scselect(args: &[String]) -> bool {
    !verb(args).is_empty()
}

fn ipconfig(args: &[String]) -> bool {
    verb(args).starts_with("set")
}

fn route(args: &[String]) -> bool {
    ["add", "delete", "change", "flush"].contains(&verb(args).as_str())
}

fn sharing(args: &[String]) -> bool {
    given(args).filter_map(|a| a.strip_prefix('-')).any(|o| o.starts_with(['a', 'e', 'r']))
}

#[cfg(test)]
mod tests {
    use super::super::{changes, decide, tool, Tool, RULE};
    use super::*;
    use model::Verdict;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    fn of(line: &str) -> Tool {
        let name = line.split(' ').next().unwrap();
        Tool::Further(Further::all().find(|f| f.name() == name).unwrap_or_else(|| panic!("{name}")))
    }

    const CHANGES: &[&str] = &[
        "systemsetup -setremotelogin on",
        "systemsetup -f -setremotelogin on",
        "systemsetup -setremoteappleevents on",
        "systemsetup -setusingnetworktime off",
        "systemsetup -SetStartupDisk /Volumes/x",
        "bputil -n",
        "bputil --permissive-security",
        "bputil -u me -p secret -k",
        "bputil -nkcas",
        "bputil -dg",
        "bputil --disable-ssv",
        "firmwarepasswd -delete",
        "firmwarepasswd -setmode command",
        "bless --mount /Volumes/x --setBoot",
        "bless --folder /Volumes/x/System --setBoot",
        "bless --folder /System/Library/CoreServices",
        "bless --folder /Volumes/../System",
        "bless --folder=/System/Library/CoreServices",
        "bless --netboot --server bsdp://1.2.3.4",
        "kmutil load -p /tmp/x.kext",
        "kmutil configure-boot -v / -c /tmp/kernel",
        "kmutil unload -b com.x",
        "kmutil create -n aux -A /tmp/aux.kc",
        "kmutil install --update-preboot --volume-root /",
        "kmutil trigger-panic-medic --volume-root /Volumes/x",
        "kextload /tmp/x.kext",
        "kextload -b com.x",
        "kextunload -b com.x",
        "kextutil /tmp/x.kext",
        "systemextensionsctl developer on",
        "systemextensionsctl reset",
        "systemextensionsctl uninstall ABCDE12345 com.x",
        "softwareupdate --schedule off",
        "softwareupdate --sched OFF",
        "softwareupdate --schedule=off",
        "softwareupdate --ignore macOS",
        "softwareupdate --set-catalog http://x/y",
        "tccutil reset All",
        "tccutil reset SystemPolicyAllFiles",
        "tccutil reset SystemPolicyAllFiles local.guard.filter",
        "tccutil reset All LOCAL.Guard.menu",
        "tccutil reset -x All local.guard",
        "tccutil reset SystemPolicyAllFiles org.example.guard.guardd",
        "tccutil reset All ORG.Example.Guard.Guardd",
        "tccutil reset",
        "sfltool resetbtm",
        "DevToolsSecurity",
        "DevToolsSecurity -enable",
        "automationmodetool enable-automationmode-without-authentication",
        "audit -t",
        "audit -e",
        "scutil --set HostName x",
        "scutil --se HostName x",
        "scutil --nc stop Work",
        "scutil --allow-new-interfaces on",
        "scselect Home",
        "ipconfig set en0 MANUAL 1.2.3.4 255.255.255.0",
        "route add default 1.2.3.4",
        "route -n delete default",
        "route -n flush",
        "sharing -a /Users/me -s 001",
        "sharing -r x",
    ];

    const READS: &[&str] = &[
        "systemsetup -getremotelogin",
        "systemsetup -listtimezones",
        "systemsetup -printCommands",
        "systemsetup",
        "bputil -d",
        "bputil -d -j -v AABBCCDD-EEFF-0011-2233-445566778899",
        "bputil --display-all-policies",
        "bputil -u nasty -e",
        "bputil --help",
        "firmwarepasswd -check",
        "bless --info /",
        "bless --folder /Volumes/dmg.x --openfolder /Volumes/dmg.x",
        "bless --info / --getBoot --plist",
        "kmutil showloaded",
        "kmutil inspect -A",
        "kmutil help load",
        "kextload",
        "kextutil -n /tmp/x.kext",
        "systemextensionsctl list",
        "systemextensionsctl developer",
        "softwareupdate --list",
        "softwareupdate -l",
        "softwareupdate --schedule",
        "softwareupdate --schedule on",
        "softwareupdate --install-rosetta --agree-to-license",
        "tccutil reset Camera com.example.app",
        "tccutil reset Camera com.example.local.guard",
        "tccutil reset Camera local.guardian.app",
        "tccutil reset Camera org.example.guardian",
        "tccutil",
        "sfltool dumpbtm",
        "sfltool list",
        "DevToolsSecurity -status",
        "automationmodetool",
        "audit -c",
        "scutil --dns",
        "scutil --get ComputerName",
        "scutil --nwi",
        "scutil --nc list",
        "scutil",
        "scselect",
        "ipconfig getifaddr en0",
        "ipconfig waitall",
        "route -n get default",
        "route monitor",
        "sharing -l",
    ];

    #[test]
    fn a_change_is_refused_to_a_session_and_a_read_is_not() {
        let tag = model::AgentTag { kind: model::AgentKind::ClaudeCode, session: "800.2".into(), root_token: model::ProcessToken::for_test(800, 2), outer: None };
        for line in CHANGES {
            let d = decide(of(line), &args(line), true, None, Some(&tag));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{line}");
            assert_eq!(decide(of(line), &args(line), true, None, None).would, Verdict::Allow, "{line}: the developer's own");
        }
        for line in READS {
            assert_eq!(changes(of(line), &args(line), true, None), None, "{line}");
            assert!(changes(of(line), &args(line), false, None).is_some(), "{line}: not read whole");
        }
        for f in Further::all() {
            let ours = |lines: &[&str]| lines.iter().any(|l| of(l) == Tool::Further(f));
            assert!(ours(CHANGES) && ours(READS) || f.name() == "kextunload", "{f:?} is tried both ways");
        }
    }

    #[test]
    fn guards_own_names_are_the_ones_it_goes_by() {
        for plist in [include_str!("../../../../app/Info.plist"), include_str!("../../../../filter/Info.plist"), include_str!("../../../es-client/guardd-Info.plist")] {
            let id = plist.split_once("<key>CFBundleIdentifier</key>").and_then(|(_, r)| r.split_once("<string>")).and_then(|(_, r)| r.split_once("</string>")).map(|(id, _)| id);
            assert!(id.is_some_and(guards_own), "{id:?}");
        }
    }

    #[test]
    fn each_is_known_by_its_path_or_apples_signature() {
        for f in Further::all() {
            let id = f.0.id;
            assert_eq!(tool(f.path(), None, false), Some(Tool::Further(f)), "{f:?}");
            assert_eq!(tool("/tmp/copy", Some(id), true), Some(Tool::Further(f)), "{f:?}: a copy elsewhere");
            assert_eq!(tool("/tmp/copy", Some(id), false), None, "{f:?}: an ad hoc claim");
            assert!(f.reason().ends_with("from a session"), "{f:?}");
            assert_eq!(Further::all().filter(|o| o.path() == f.path() || o.0.id == id || o.name() == f.name()).count(), 1, "{f:?} is named once");
        }
    }
}
