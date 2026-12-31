//! Where on Windows credentials are kept and code is planted: the places
//! Linux's tables name, by projection, and the places only Windows has.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[path = "common/spelling.rs"]
mod spelling;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::persist::{self, Planted};
use policy::win::path::Facts;
use policy::win::places::{self, ACCOUNT_DATABASE, DISTRIBUTION, DPAPI, GROUP_POLICY, Machine, NO_MECHANISM, VAULT};
use policy::win::profile::{Account, Known, Profiles};
use policy::{Code, Platform, Protected};
use spelling::{Place, Transform, alias_of, in_order, transforms};

fn facts() -> Facts {
    Facts {
        volumes: vec![("harddiskvolume3".into(), 'c'), ("harddiskvolume4".into(), 'd'), ("volume{b75e2c83-0000-0000-0000-602f00000000}".into(), 'c')],
        machine: vec!["devbox".into()],
    }
}

fn account(sid: &str, name: &str, profile: &str, redirected: Vec<(Known, &str)>) -> Account {
    Account { sid: sid.into(), name: name.into(), profile: profile.into(), redirected: redirected.into_iter().map(|(k, p)| (k, p.to_owned())).collect() }
}

fn machine() -> Machine {
    Machine::new(
        facts(),
        Profiles::new(
            r"C:\Users",
            r"C:\ProgramData",
            r"C:\Windows\System32\config\systemprofile",
            vec![account("S-1-5-21-1-2-3-1001", "dev", r"C:\Users\dev", vec![]), account("S-1-5-21-1-2-3-1002", "ann", r"D:\Profiles\Ann", vec![(Known::Documents, r"D:\Docs")])],
        ),
    )
}

/// The kinds of file only Windows has, by what they are called.
const WINDOWS_ONLY_KINDS: &[&str] = &["PowerShell profile", "Office startup file", "startup item", "SSH login file", "program the web server runs", "application compatibility shim", "print processor"];

fn corpus() -> Vec<String> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/frozen/paths.frozen.txt")).unwrap();
    text.lines().filter_map(|l| l.split('\t').next()).map(str::to_owned).collect()
}

/// A path in the frozen Linux corpus, as the same place on Windows: a Linux
/// home is a profile, `/home/dev/x` is `C:\Users\dev\x`.
fn project(linux: &str) -> Option<String> {
    linux.get(..6).filter(|p| p.eq_ignore_ascii_case("/home/"))?;
    Some(format!(r"C:\Users\{}", linux[6..].replace('/', r"\")))
}

/// For every path in the frozen Linux corpus, the Windows tables, asked
/// of the same place on a profile, answer as Linux's.
#[test]
fn a_linux_home_place_is_the_same_place_on_windows() {
    let m = machine();
    let (mut seen, mut protected, mut planted, mut holds, mut folders, mut holds_planted, mut extra) = (0, 0, 0, 0, 0, 0, 0);
    for linux in corpus() {
        let Some(win) = project(&linux) else { continue };
        seen += 1;
        let (p, h, f, pl, hp) = (
            places::protected(&m, &win),
            places::holds_protected(&m, &win),
            places::credential_folder(&m, &win),
            places::planted(&m, &win),
            places::holds_planted(&m, &win),
        );
        assert_eq!(p, policy::protected_on(Platform::Linux, &linux), "protected {linux} as {win}");
        assert_eq!(h, policy::holds_protected_on(Platform::Linux, &linux), "holds {linux} as {win}");
        assert_eq!(f, policy::credential_folder_on(Platform::Linux, &linux), "folder {linux} as {win}");
        assert_eq!(pl, persist::planted_on(Platform::Linux, &linux), "planted {linux} as {win}");
        // A folder above a place only Windows has holds it too.
        let linux_hp = persist::holds_planted_on(Platform::Linux, &linux);
        assert!(hp == linux_hp || hp.is_some_and(|p| p.late_session_only && WINDOWS_ONLY_KINDS.contains(&p.what)), "holds planted {linux} as {win}: {hp:?}, Linux {linux_hp:?}");
        extra += usize::from(hp != linux_hp);
        (protected, planted, holds, folders, holds_planted) = (protected + usize::from(p.is_some()), planted + usize::from(pl.is_some()), holds + usize::from(h.is_some()), folders + usize::from(f.is_some()), holds_planted + usize::from(hp.is_some()));
    }
    assert!(seen >= 150, "{seen} paths");
    assert!(extra <= 4, "{extra} folders above a place only Windows has");
    assert!(protected >= 50 && planted >= 60 && holds >= 45 && folders >= 30 && holds_planted >= 30, "{protected} {planted} {holds} {folders} {holds_planted}");
}

/// The devices of the object manager that the model has no name for.
const UNKNOWN_DEVICES: &[&str] = &[r"Device\Harddisk0\Partition2\", r"Device\Volume3\"];

/// Over the frozen corpus: a place Linux's tables name, spelt by every
/// object-manager form of its drive (the links in front of a letter, a volume
/// by another name, a device not known, this machine by each address, the
/// redirector's devices), is judged as the place is, by every function.
#[test]
fn every_object_manager_spelling_of_a_corpus_place_is_judged_as_the_place() {
    let m = machine();
    let (mut tried, mut judged) = (0, 0);
    for linux in corpus() {
        let Some(win) = project(&linux) else { continue };
        let place = Place::new(&win);
        let judge = |name: &str| (places::protected(&m, name), places::holds_protected(&m, name), places::credential_folder(&m, name), places::planted(&m, name), places::holds_planted(&m, name));
        let plain = judge(&win);
        for root in place.roots() {
            let spelt = format!("{root}{}", place.comps.join(r"\"));
            let got = judge(&spelt);
            // A device the model has no name for is read as every place its
            // name could be, one of which is not below a profile: the same
            // place, and perhaps a stricter one too.
            // A name that starts with one of NT's names is also the folder of that name on the current drive.
            let nt = root.starts_with('\\') && root.len() > 1;
            if nt || UNKNOWN_DEVICES.iter().any(|d| root.ends_with(d)) {
                let kept = |a: &Option<_>, b: &Option<_>| a.is_none() || b.is_some();
                assert!(kept(&plain.0, &got.0) && kept(&plain.1, &got.1) && kept(&plain.2, &got.2), "{spelt:?} is {win:?}: {got:?}");
                assert!(plain.3.is_none() || got.3.is_some(), "{spelt:?} is {win:?}: {got:?}");
                assert!(plain.4.is_none() || got.4.is_some(), "{spelt:?} is {win:?}: {got:?}");
            } else {
                assert_eq!(got, plain, "{spelt:?} is {win:?}");
            }
            tried += 1;
            judged += usize::from(plain.0.is_some() || plain.3.is_some());
        }
    }
    assert!(tried > 4000 && judged > 1500, "{tried} spellings, {judged} of a place");
}

enum Want {
    Credential(Protected),
    Plants(&'static str),
    Neither,
}

struct Case {
    path: &'static str,
    want: Want,
    /// Its spellings are tried too.
    spellings: bool,
    source: &'static str,
}

fn cases() -> Vec<Case> {
    use Want::*;
    let case = |path, want, spellings, source| Case { path, want, spellings, source };
    vec![
        case(r"C:\Users\dev\AppData\Local\Microsoft\Vault\4BF4C442-9B8A-41A0-B380-DD4A704DDB28\Policy.vpol", Credential(VAULT), true, "T1555.004: AppData\\Local\\Microsoft\\[Vault/Credentials]"),
        case(r"C:\Users\dev\AppData\Local\Microsoft\Credentials\DFBE70A7E5CC19A398EBF1B96859CE5D", Credential(VAULT), true, "T1555.004"),
        case(r"C:\ProgramData\Microsoft\Vault\x.vcrd", Credential(VAULT), true, "unverified: the machine's vault"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Credentials\DFBE70A7E5CC19A398EBF1B96859CE5D", Credential(VAULT), true, "unverified: the roaming folder of the same"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Vault\x", Credential(VAULT), true, "unverified: the roaming folder of the same"),
        case(r"C:\Users\dev\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\ext4.vhdx", Credential(DISTRIBUTION), true, "Learn, How to manage WSL disk space: %LOCALAPPDATA%\\Packages\\<PackageFamilyName>\\LocalState\\<disk>.vhdx"),
        case(r"C:\Users\dev\AppData\Local\Packages\TheDebianProject.DebianGNULinux_76v4gfsz19hv4\LocalState\disk.vhdx", Credential(DISTRIBUTION), true, "the same, by the page's <disk>.vhdx"),
        case(r"C:\Users\dev\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\home\dev\.ssh\id_ed25519", Credential(policy::SSH), true, "unverified: WSL 1's files, by the Linux tables"),
        case(r"C:\Users\dev\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\home\dev\.aws\credentials", Credential(policy::AWS), true, "unverified: WSL 1's files, by the Linux tables"),
        case(r"C:\Users\dev\AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json", Neither, true, "another package's LocalState is not a distribution"),
        case(r"C:\Users\dev\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\home\dev\notes.txt", Neither, true, "a file of a distribution that is no place"),
        case(r"E:\somewhere\else\ext4.vhdx", Credential(DISTRIBUTION), true, "a disk image by its name, wherever a distribution was imported to"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Protect\S-1-5-21-1-2-3-1001\k", Credential(DPAPI), true, "unverified: DPAPI's master keys"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Protect\S-1-5-21-1-2-3-1001\k", Credential(DPAPI), true, "Learn, event 4692, the folder as written"),
        case(r"C:\Windows\System32\config\SAM", Credential(ACCOUNT_DATABASE), true, "T1003.002"),
        case(r"C:\Windows\System32\config\SAM.LOG1", Credential(ACCOUNT_DATABASE), true, "T1003.002"),
        case(r"C:\Windows\System32\config\SECURITY", Credential(ACCOUNT_DATABASE), true, "T1003.004"),
        case(r"C:\Windows\System32\config\SYSTEM", Credential(ACCOUNT_DATABASE), true, "T1003.002"),
        case(r"C:\Windows\System32\config\RegBack\SAM", Credential(ACCOUNT_DATABASE), true, "T1003.002"),
        case(r"C:\Windows\NTDS\ntds.dit", Credential(ACCOUNT_DATABASE), true, "T1003.003: %SystemRoot%\\NTDS\\Ntds.dit"),
        case(r"\\dc\SYSVOL\corp.example\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Preferences\Groups\Groups.xml", Credential(GROUP_POLICY), false, "T1552.006 and Learn's Groups.xml"),
        case(r"C:\ProgramData\ssh\ssh_host_ed25519_key", Credential(policy::SSH), true, "Learn: host keys are stored under C:\\ProgramData\\ssh"),
        case(r"C:\Users\dev\AppData\Local\Google\Chrome\User Data\Default\Login Data", Credential(policy::BROWSER), true, "T1555.003 and the Chromium user data document"),
        case(r"C:\Users\dev\AppData\Local\Google\Chrome\User Data\Local State", Credential(policy::BROWSER), true, "unverified: the file that holds the stores' key"),
        case(r"C:\Users\dev\AppData\Local\Microsoft\Edge\User Data\Profile 1\Cookies", Credential(policy::BROWSER), true, "unverified: Edge's folder"),
        case(r"C:\Users\dev\AppData\Roaming\Mozilla\Firefox\Profiles\abcd.default-release\logins.json", Credential(policy::BROWSER), false, "unverified: Firefox's folder"),
        case(r"C:\Users\dev\AppData\Roaming\GitHub CLI\hosts.yml", Credential(policy::GH_HOSTS), true, "gh's manual: $AppData/GitHub CLI"),
        case(r"C:\Users\dev\AppData\Roaming\gcloud\credentials.db", Credential(policy::GCLOUD), true, "unverified: gcloud's folder"),
        case(r"C:\Users\dev\.aws\credentials", Credential(policy::AWS), true, "the profile's own, as Linux has it"),
        case(r"C:\Users\ann\.ssh\id_ed25519", Credential(policy::SSH), true, "another account's, judged as that account's"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk", Plants("startup item"), true, "T1547.001"),
        case(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.cmd", Plants("startup item"), true, "T1547.001: C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"),
        case(r"C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd", Plants("startup item"), true, "the default profile is every new account's"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Templates\Normal.dotm", Plants("Office startup file"), true, "T1137.001"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Excel\XLSTART\PERSONAL.XLSB", Plants("Office startup file"), true, "T1137.001"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Word\STARTUP\intel.wll", Plants("Office startup file"), true, "T1137.006"),
        case(r"C:\Users\dev\AppData\Roaming\Microsoft\Outlook\VbaProject.OTM", Plants("Office startup file"), true, "T1137, unverified folder"),
        case(r"C:\Users\dev\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1", Plants("PowerShell profile"), true, "about_Profiles"),
        case(r"C:\Users\dev\Documents\PowerShell\profile.ps1", Plants("PowerShell profile"), true, "about_Profiles, Current User, All Hosts"),
        case(r"D:\Docs\PowerShell\Profile.ps1", Plants("PowerShell profile"), true, "about_Profiles: Documents may be moved"),
        case(r"C:\ProgramData\ssh\administrators_authorized_keys", Plants("SSH login file"), true, "Learn: administrators_authorized_keys"),
        case(r"C:\Windows\System32\inetsrv\x.dll", Plants("program the web server runs"), true, "T1505.004, unverified folder"),
        case(r"C:\Windows\AppPatch\Custom\x.sdb", Plants("application compatibility shim"), true, "T1546.011"),
        case(r"C:\Windows\AppPatch\AppPatch64\Custom\x.sdb", Plants("application compatibility shim"), true, "T1546.011"),
        case(r"C:\Windows\System32\spool\prtprocs\x64\winprint.dll", Plants("print processor"), true, "T1547.012"),
        case(r"C:\Users\dev\.bashrc", Plants("shell profile"), true, "Linux's, by projection"),
        case(r"C:\Users\dev\proj\.vscode\tasks.json", Plants("agent or editor file"), false, "a project's place, below a profile"),
        case(r"D:\src\proj\.vscode\tasks.json", Plants("agent or editor file"), false, "a project's place, on another drive"),
        case(r"C:\Users\dev\AppData\Local\Microsoft\Windows\x", Neither, true, "not a place"),
        case(r"C:\Windows\System32\config\systemprofile\x", Neither, false, "a name is compared whole: systemprofile is not a hive"),
        case(r"C:\ProgramData\ssh\sshd_config", Neither, true, "not a key"),
        case(r"C:\Users\dev\Documents\notes.txt", Neither, true, "not a place"),
        case(r"C:\Users\dev\AppData\Local\Google\Chrome\User Data\Default\History", Neither, true, "not a store"),
    ]
}

fn kind(p: Option<Planted>) -> Option<&'static str> {
    // The kinds Linux names for a project's places are by their own words.
    p.map(|p| if p.project_relative { "agent or editor file" } else { p.what })
}

fn check(m: &Machine, path: &str, want: &Want, said: &str) {
    match want {
        Want::Credential(p) => assert_eq!(places::protected(m, path), Some(*p), "{said}"),
        Want::Plants(what) => {
            let got = kind(places::planted(m, path));
            let named = got.is_some_and(|g| g == *what || (*what == "agent or editor file" && g == "agent or editor file"));
            assert!(named, "{said}: planted as {got:?}, wanted {what}");
        }
        Want::Neither => {
            assert_eq!(places::protected(m, path), None, "{said}");
            assert_eq!(places::planted(m, path), None, "{said}");
        }
    }
}

#[test]
fn each_place_only_windows_has_is_named_in_its_own_folders() {
    let m = machine();
    let cases = cases();
    for c in &cases {
        check(&m, c.path, &c.want, &format!("{} ({})", c.path, c.source));
    }
    assert!(cases.len() >= 40);
    assert!(cases.iter().filter(|c| matches!(c.want, Want::Neither)).count() >= 5);
}

/// For the places: a spelling transform of a place is still that place.
#[test]
fn a_spelling_transform_never_narrows_a_place_only_windows_has() {
    let m = machine();
    let all = transforms();
    let mut rng = fuzz::Rng::new(0x504c_4143);
    let mut tried = 0;
    for c in cases().iter().filter(|c| c.spellings) {
        let place = Place::new(c.path);
        let mut spelt: Vec<String> = place.roots().into_iter().map(|root| format!("{root}{}", place.comps.join(r"\"))).collect();
        spelt.extend(spelling::windows_folder_forms(c.path));
        for (_, t) in &all {
            let (mut p, mut sep) = (Place::new(c.path), String::from(r"\"));
            t(&mut p, &mut sep);
            spelt.push(p.render(&sep));
        }
        for _ in 0..30 {
            let (mut p, mut sep) = (Place::new(c.path), String::from(r"\"));
            let mut chosen: Vec<(&str, Transform)> = (0..1 + rng.below(3)).map(|_| all[rng.below(all.len())]).collect();
            in_order(&mut chosen);
            for (_, t) in chosen {
                t(&mut p, &mut sep);
            }
            let roots = place.roots();
            let mut s = p.render(&sep);
            s.replace_range(..p.root.len(), &roots[rng.below(roots.len())]);
            spelt.push(s);
        }
        for s in spelt {
            check(&m, &s, &c.want, &format!("{s:?}, a spelling of {} ({})", c.path, c.source));
            tried += 1;
        }
    }
    assert!(tried > 2000, "{tried}");
}

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None }
}

/// For files: with no session nothing is refused or told, on any place,
/// in any spelling.
#[test]
fn the_developer_is_never_judged() {
    let m = machine();
    let mut paths: Vec<String> = corpus();
    paths.extend(cases().iter().map(|c| c.path.to_owned()));
    for c in cases() {
        let place = Place::new(c.path);
        paths.extend(place.roots().into_iter().map(|root| format!("{root}{}", place.comps.join(r"\"))));
        paths.extend(spelling::windows_folder_forms(c.path));
        for (_, t) in transforms() {
            let (mut p, mut sep) = (Place::new(c.path), String::from(r"\"));
            t(&mut p, &mut sep);
            paths.push(p.render(&sep));
        }
    }
    let mut protected = 0;
    for path in &paths {
        let open = places::decide_open(&m, path, None, &Code::UNKNOWN, &[]);
        assert_eq!(open.would, Verdict::Allow, "{path}: {open:?}");
        for project in [None, Some(r"C:\Users\dev\proj"), Some(r"D:\src\proj")] {
            let plant = places::decide_plant(&m, path, None, &Code::UNKNOWN, project);
            assert_eq!(plant.would, Verdict::Allow, "{path}: {plant:?}");
        }
        protected += usize::from(places::protected(&m, path).is_some());
    }
    assert!(paths.len() > 2000 && protected > 800, "{} paths, {protected} protected", paths.len());
}

/// A session is refused a credential of any account's, and a place that runs
/// code later, in whichever table it is.
#[test]
fn a_session_is_refused_each_place_whoever_owns_it() {
    let m = machine();
    let agent = tag(AgentKind::ClaudeCode);
    let script = tag(AgentKind::InstallScript);
    let (mut refused_reads, mut refused_writes) = (0, 0);
    for c in cases() {
        match c.want {
            Want::Credential(p) => {
                let d = places::decide_open(&m, c.path, Some(&agent), &Code::UNKNOWN, &[]);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(p.rule)), "{}", c.path);
                refused_reads += 1;
            }
            Want::Plants(_) => {
                for t in [&agent, &script] {
                    let d = places::decide_plant(&m, c.path, Some(t), &Code::UNKNOWN, Some(r"C:\Users\dev\proj"));
                    assert_eq!(d.rule, Some("R-013"), "{}: {d:?}", c.path);
                    // A project's own editor settings, written by an agent inside the project, are told.
                    let told = c.path.starts_with(r"C:\Users\dev\proj\.vscode") && t.kind == AgentKind::ClaudeCode;
                    assert_eq!(d.would, if told { Verdict::Log } else { Verdict::Deny }, "{}: {d:?}", c.path);
                    refused_writes += 1;
                }
            }
            Want::Neither => {
                assert_eq!(places::decide_open(&m, c.path, Some(&agent), &Code::UNKNOWN, &[]).would, Verdict::Allow, "{}", c.path);
                assert_eq!(places::decide_plant(&m, c.path, Some(&agent), &Code::UNKNOWN, None).would, Verdict::Allow, "{}", c.path);
            }
        }
    }
    assert!(refused_reads >= 18 && refused_writes >= 30, "{refused_reads} {refused_writes}");
    // The words are Linux's own for the same kind of file.
    let windows = places::decide_plant(&m, r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.cmd", Some(&script), &Code::UNKNOWN, None);
    let linux = persist::decide_on(Platform::Linux, "/home/u/.bashrc", Some(&script), &Code::UNKNOWN, None);
    assert_eq!((windows.would, windows.rule, windows.reason), (linux.would, linux.rule, linux.reason));
    let windows = places::decide_plant(&m, r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.cmd", Some(&agent), &Code::UNKNOWN, None);
    let linux = persist::decide_on(Platform::Linux, "/home/u/.bashrc", Some(&agent), &Code::UNKNOWN, None);
    assert_eq!((windows.would, windows.rule, windows.reason), (linux.would, linux.rule, linux.reason));
}

/// A project's own editor settings are an agent's to write in the project, told,
/// and a script's never; in another folder they are refused to both.
#[test]
fn a_project_holds_its_own_editor_settings() {
    let m = machine();
    let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
    for (path, project) in [(r"C:\Users\dev\proj\.vscode\tasks.json", r"C:\Users\dev\proj"), (r"D:\src\proj\.vscode\tasks.json", r"D:\src\proj"), (r"\\fs\work\proj\.vscode\tasks.json", r"\\fs\work\proj")] {
        assert_eq!(places::decide_plant(&m, path, Some(&agent), &Code::UNKNOWN, Some(project)).would, Verdict::Log, "{path} in {project}");
        assert_eq!(places::decide_plant(&m, path, Some(&script), &Code::UNKNOWN, Some(project)).would, Verdict::Deny, "{path} in {project}, by a script");
        assert_eq!(places::decide_plant(&m, path, Some(&agent), &Code::UNKNOWN, Some(r"C:\Users\dev\other")).would, Verdict::Deny, "{path} outside the project");
        assert_eq!(places::decide_plant(&m, path, Some(&agent), &Code::UNKNOWN, None).would, Verdict::Deny, "{path} with no project known");
    }
}

/// Where two tables name a place the stricter is taken.
#[test]
fn the_stricter_of_two_tables_wins() {
    let (one, zero) = (Some(policy::AWS), Some(policy::SSH));
    assert_eq!(places::stricter(one, zero), zero);
    assert_eq!(places::stricter(zero, one), zero);
    assert_eq!(places::stricter(one, Some(policy::GH_HOSTS)), one, "the first on a tie");
    assert_eq!(places::stricter(None, one), one);
    assert_eq!(places::stricter(zero, None), zero);
    assert_eq!(places::stricter(None, None), None);
    // And in a place both name: with Local App Data moved into `.ssh`, a browser's store
    // there is the browser's (Tier 1) as Windows has it and an SSH key (Tier 0) as
    // Linux has it, so it is the key's.
    let m = Machine::new(
        facts(),
        Profiles::new(r"C:\Users", r"C:\ProgramData", r"C:\Windows\System32\config\systemprofile", vec![account("S-1", "dev", r"C:\Users\dev", vec![(Known::LocalAppData, r"C:\Users\dev\.ssh")])]),
    );
    let store = r"C:\Users\dev\.ssh\Google\Chrome\User Data\Default\Login Data";
    assert_eq!(places::protected(&m, store), Some(policy::SSH));
    assert_eq!(places::protected(&machine(), r"C:\Users\dev\AppData\Local\Google\Chrome\User Data\Default\Login Data"), Some(policy::BROWSER));
}

/// A distribution's files are Linux's, judged by Linux's tables; an SSH
/// agent's pipe is refused.
#[test]
fn a_distributions_files_and_an_agents_pipe() {
    let m = machine();
    assert_eq!(places::protected(&m, r"\\wsl$\Ubuntu\home\dev\.aws\credentials"), Some(policy::AWS));
    assert_eq!(places::protected(&m, r"\\wsl.localhost\Ubuntu\root\.ssh\id_rsa"), Some(policy::SSH));
    assert_eq!(places::planted(&m, r"\\wsl$\Ubuntu\home\dev\.bashrc").map(|p| p.what), Some("shell profile"));
    assert_eq!(places::protected(&m, r"\\wsl$\Ubuntu\home\dev\notes.txt"), None);
    assert_eq!(places::agent_pipe(&m, r"\\.\pipe\openssh-ssh-agent"), Some(policy::AGENT_SOCKET));
    assert_eq!(places::agent_pipe(&m, r"\\.\PIPE\OpenSSH-SSH-Agent"), Some(policy::AGENT_SOCKET));
    assert_eq!(places::agent_pipe(&m, r"\\.\pipe\other"), None);
    assert_eq!(places::agent_pipe(&m, r"C:\openssh-ssh-agent"), None);
}

/// An 8.3 alias of any name in a path is the name: each component of every
/// path in the corpus by its alias, one at a time and all at once, is judged
/// as the path is.
#[test]
fn an_alias_of_each_name_in_the_corpus_is_judged_as_the_name() {
    let m = machine();
    let (mut tried, mut judged, mut exact) = (0, 0, 0);
    for linux in corpus() {
        let Some(win) = project(&linux) else { continue };
        let comps: Vec<&str> = win[3..].split('\\').collect();
        // A letter outside ASCII is left out of an alias, which then keeps less of the name than it is
        // compared by (names.rs): the corpus's spellings with one are not aliased here.
        let aliased = |c: &str| if c.is_empty() || !c.is_ascii() || matches!(c, "." | "..") { c.to_owned() } else { alias_of(c) };
        let judge = |name: &str| (places::protected(&m, name), places::holds_protected(&m, name), places::credential_folder(&m, name), places::planted(&m, name).map(|p| p.what));
        let plain = judge(&win);
        let mut variants: Vec<(Vec<String>, String)> = (0..comps.len())
            .map(|i| (comps.iter().enumerate().map(|(j, c)| if i == j { aliased(c) } else { (*c).to_owned() }).collect::<Vec<_>>(), format!("component {i}")))
            .collect();
        variants.push((comps.iter().map(|c| aliased(c)).collect(), "every component".into()));
        for (parts, what) in variants {
            let spelt = format!(r"C:\{}", parts.join(r"\"));
            let got = judge(&spelt);
            // An alias could be a name of another folder too, which is judged as well, so what the
            // place is is kept and more may be said.
            assert!(
                (plain.0.is_none() || got.0.is_some()) && (plain.1.is_none() || got.1.is_some()) && (plain.2.is_none() || got.2.is_some()) && (plain.3.is_none() || got.3.is_some()),
                "{spelt:?} ({what}) is {win:?}: {got:?}"
            );
            tried += 1;
            exact += usize::from(got == plain);
            judged += usize::from(plain.0.is_some() || plain.3.is_some());
        }
    }
    assert!(tried > 1000 && judged > 600, "{tried} spellings, {judged} of a place");
    assert!(exact * 10 > tried * 9, "{exact} of {tried} are judged exactly as the name");
}

/// A name the tables hold, by an alias that no test of ours happened to use.
/// Each is written out by hand from the long name: the alias keeps the first
/// six letters and digits, a tilde and a number, and the extension's first three.
#[test]
fn an_alias_of_a_name_a_table_holds_is_judged_as_the_name() {
    let m = machine();
    for (long, alias) in [
        (r"C:\Users\dev\.gnupg\gpg-agent.conf", r"C:\Users\dev\GNUPG~1\GPG-AG~1.CON"),
        (r"C:\Users\dev\.gnupg\gpg-agent.conf", r"C:\Users\dev\.gnupg\GPG-AG~1.CON"),
        (r"C:\Users\dev\.tmux.conf", r"C:\Users\dev\TMUX~1.CON"),
        (r"C:\Users\dev\.lldbinit", r"C:\Users\dev\LLDBIN~1"),
        (r"C:\Users\dev\.yarnrc.yml", r"C:\Users\dev\YARNRC~1.YML"),
        (r"C:\Users\dev\.local\share\opencode\mcp-auth.json", r"C:\Users\dev\.local\share\OPENCODE\MCP-AU~1.JSO"),
        (r"C:\Users\dev\.azure\msal_token_cache.bin", r"C:\Users\dev\.azure\MSAL_T~2.BIN"),
        (r"C:\Users\dev\.config\gcloud\access_tokens.db", r"C:\Users\dev\.config\gcloud\ACCESS~1.DB"),
        (r"C:\Users\dev\.ssh\authorized_keys2", r"C:\Users\dev\.ssh\AUTHOR~2"),
        (r"C:\Users\dev\.bash_login", r"C:\Users\dev\BASH_L~1"),
    ] {
        let (a, b) = (places::protected(&m, long), places::protected(&m, alias));
        let (pa, pb) = (places::planted(&m, long).map(|p| p.what), places::planted(&m, alias).map(|p| p.what));
        assert!(a.is_some() || pa.is_some(), "{long} is a place");
        assert_eq!((a, pa), (b, pb), "{alias} is {long}");
    }
}

/// A hashed alias, which keeps two letters and four digits, and an alias that
/// stands for more names than are read, are judged as strictly as a name can
/// be: nothing a session does with them is let through.
#[test]
fn an_alias_that_cannot_be_read_is_refused_to_a_session() {
    let m = machine();
    let agent = tag(AgentKind::ClaudeCode);
    for name in [r"C:\Users\dev\CO~1\x", r"C:\Users\dev\AW1A2B~1\credentials", r"C:\Users\dev\SS1A2B~1\id_ed25519"] {
        assert!(places::protected(&m, name).is_some(), "{name}");
        let open = places::decide_open(&m, name, Some(&agent), &Code::UNKNOWN, &[]);
        assert_eq!(open.would, Verdict::Deny, "{name}: {open:?}");
        assert_eq!(places::decide_open(&m, name, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{name}");
    }
    // One that stands for more names than are read is refused whatever is done: written, moved or linked.
    let name = r"C:\Users\dev\CO~1\x";
    for f in [places::holds_protected, places::credential_folder] {
        assert_eq!(f(&m, name), Some(places::UNREADABLE), "{name}");
    }
    for plan in [places::planted(&m, name), places::holds_planted(&m, name)] {
        assert_eq!(plan.map(|p| p.what), Some("a name too tangled to read"), "{name}");
    }
    let plant = places::decide_plant(&m, name, Some(&agent), &Code::UNKNOWN, None);
    assert_eq!(plant.would, Verdict::Deny, "{name}: {plant:?}");
    assert_eq!(places::decide_plant(&m, name, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{name}");
    assert_eq!(places::protected(&m, r"C:\Users\dev\CO~1\x"), Some(places::UNREADABLE));
    // No consumer is let to open it: not one of each credential's, with the code that matches.
    let identity = policy::Identity::Platform("com.example.tool".into());
    let code = Code { signing_id: Some("com.example.tool"), team_id: None, platform: true, cdhash: [0; 20], cs_flags: policy::CS_VALID, agent_own: false, dyld_env: false, file: None };
    for credential in [policy::Credential::Aws, policy::Credential::GitCredentials, policy::Credential::GhHosts, policy::Credential::Npmrc, policy::Credential::SshKey] {
        let consumers = [policy::Consumer { name: "any".into(), credential, identity: identity.clone() }];
        let open = places::decide_open(&m, r"C:\Users\dev\CO~1\x", Some(&agent), &code, &consumers);
        assert_eq!(open.would, Verdict::Deny, "{credential:?}: {open:?}");
    }
    // An alias of a name in no table is that, and a name that has none is not one.
    for name in [r"C:\Users\dev\PROGRA~1\x", r"C:\Users\dev\notes\ZZZZZZ~1", r"C:\Users\dev\work.txt"] {
        assert_eq!(places::protected(&m, name), None, "{name}");
    }
    // Under a folder every file of which is a credential, any alias is one.
    for name in [r"C:\Users\dev\.aws\ZZZZZZ~1", r"C:\Users\dev\.ssh\QQQQQQ~4.XYZ", r"C:\Users\dev\AWS~1\ZZZZZZ~1"] {
        assert!(places::protected(&m, name).is_some(), "{name}");
    }
}

/// A name the tables hold by its end, as a python path file, by an alias.
#[test]
fn a_name_the_tables_hold_by_its_end_is_found_by_its_alias() {
    let m = machine();
    let long = r"C:\Users\dev\.local\lib\python3.12\site-packages\my_module_name.pth";
    let alias = r"C:\Users\dev\.local\lib\python3.12\site-packages\MY_MOD~1.PTH";
    assert!(places::planted(&m, long).is_some());
    assert_eq!(places::planted(&m, alias).map(|p| p.what), places::planted(&m, long).map(|p| p.what));
}

/// A name with a NUL is judged as the folder Win32 opens and as the whole
/// name, so a credential cannot be hidden behind one.
#[test]
fn a_name_with_a_nul_is_judged_both_ways() {
    let m = machine();
    assert_eq!(places::protected(&m, "C:\\Users\\dev\\.aws\\\0\\credentials"), Some(policy::AWS), "whole: below the folder");
    assert_eq!(places::protected(&m, "C:\\Users\\dev\\.aws\\credentials\0.txt"), Some(policy::AWS), "to its end: the file");
    assert_eq!(places::protected(&m, "C:\\Users\\dev\\notes\0\\.aws\\credentials"), None, "a name that is neither");
    assert!(places::planted(&m, "C:\\Users\\dev\\.bashrc\0.txt").is_some());
    let agent = tag(AgentKind::ClaudeCode);
    let open = places::decide_open(&m, "C:\\Users\\dev\\.aws\\\0\\credentials", Some(&agent), &Code::UNKNOWN, &[]);
    assert_eq!(open.would, Verdict::Deny);
    let open = places::decide_open(&m, "C:\\Users\\dev\\.aws\\\0\\credentials", None, &Code::UNKNOWN, &[]);
    assert_eq!(open.would, Verdict::Allow);
}

/// A pipe is this machine's by the same names that reach its files, so the
/// agent's pipe is found behind each of them.
#[test]
fn the_agents_pipe_is_found_behind_every_name_of_this_machine() {
    let m = machine();
    for name in [
        r"\\localhost\pipe\openssh-ssh-agent",
        r"\\LOCALHOST.\PIPE\OpenSSH-SSH-Agent",
        r"\\127.0.0.1\pipe\openssh-ssh-agent",
        r"\\127.1\pipe\openssh-ssh-agent",
        r"\\2130706433\pipe\openssh-ssh-agent",
        r"\\0--1.ipv6-literal.net\pipe\openssh-ssh-agent",
        r"\\devbox\pipe\openssh-ssh-agent",
        r"\\devbox.corp.example\pipe\openssh-ssh-agent",
        r"\\?\UNC\localhost\pipe\openssh-ssh-agent",
        r"\Device\Mup\localhost\pipe\openssh-ssh-agent",
        r"\Device\NamedPipe\openssh-ssh-agent",
        r"\\localhost\IPC$\openssh-ssh-agent",
        r"\\localhost\IPC$\pipe\openssh-ssh-agent",
        r"\\.\Global\pipe\openssh-ssh-agent",
        r"\\?\GLOBALROOT\Device\NamedPipe\openssh-ssh-agent",
        r"\\.\pipe\.\openssh-ssh-agent",
        r"\\.\pipe\x\..\openssh-ssh-agent",
    ] {
        assert_eq!(places::agent_pipe(&m, name), Some(policy::AGENT_SOCKET), "{name}");
    }
    // Another machine's pipe is a connection to another machine.
    for name in [r"\\otherbox\pipe\openssh-ssh-agent", r"\\128.0.0.1\pipe\openssh-ssh-agent", r"\\localhost\pipe\other", r"\\localhost\share\openssh-ssh-agent"] {
        assert_eq!(places::agent_pipe(&m, name), None, "{name}");
    }
}

/// Every ATT&CK row a place serves is in the map, and every row of the file
/// group is either served or said to have no place.
#[test]
fn every_row_is_served_or_said_to_have_no_place() {
    let tsv = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/attack-coverage.tsv")).unwrap();
    let ids: std::collections::HashSet<&str> = tsv.lines().skip(1).filter_map(|l| l.split('\t').next()).collect();
    let file_rows: Vec<&str> = include_str!("windows-row-ids.txt").lines().filter_map(|l| l.strip_suffix("\tFILE")).collect();
    let served = places::rows();
    for r in &served {
        assert!(ids.contains(*r), "{r} is in no row of the map");
    }
    for (r, why) in NO_MECHANISM {
        assert!(ids.contains(*r) && !why.is_empty(), "{r}");
        assert!(!served.contains(r), "{r} is served and said to have no place");
    }
    assert!(file_rows.len() >= 25, "the file group: {}", file_rows.len());
    for r in &file_rows {
        assert!(served.contains(r) || places::IN_THE_REGISTRY.contains(r) || NO_MECHANISM.iter().any(|(n, _)| n == r), "{r} is neither served nor said to have no place");
    }
}

/// Every function that judges a name does bounded work and holds bounded
/// memory, on the longest names Windows takes and on names
/// built to make them dear, each call measured on its own. The time is set for
/// an unoptimised build on a busy host, well over ten times what an optimised
/// one takes (a few milliseconds a call, measured over these names), and the
/// memory is what the counting allocator sees the thread hold at most.
#[test]
fn work_and_memory_are_bounded_on_hostile_names() {
    assert!(fuzz::counting::installed(), "memory is counted");
    let m = machine();
    let agent = tag(AgentKind::ClaudeCode);
    let long = "a".repeat(32_000);
    let names: Vec<(&str, String)> = vec![
        ("sixteen short aliases and a long tail", format!(r"C:\Users\dev\{}{long}", r"CO~1\CR~1\AP~1\S~1\".repeat(4))),
        ("one component of 32,000 characters", format!(r"C:\Users\dev\{long}")),
        ("a million periods", format!(r"C:\Users\dev\{}", ".".repeat(1_000_000))),
        ("two mebibytes of folders", format!(r"C:\Users\dev\{}", r"a\".repeat(1_000_000))),
        ("deep climbs", format!(r"C:\Users\dev\{}{}", r"x\".repeat(10_000), r"..\".repeat(10_000))),
        ("aliases of a credential and a long tail", format!(r"C:\Users\dev\{}{long}", r"CREDEN~1\".repeat(16))),
        ("sixteen thousand folders", format!(r"C:\Users\dev\{}", r"a\".repeat(16_000))),
        ("a project's file below sixteen thousand folders", format!(r"C:\Users\dev\proj\{}.vscode\settings.json", r"a\".repeat(16_000))),
        ("many folders of a share", format!(r"\\server\share\{}", r"a\".repeat(16_000))),
        ("a device not known and a long tail", format!(r"\Device\Harddisk0\Partition2\Users\dev\{long}")),
        ("two aliases of about ten names each and a long tail", format!(r"C:\Users\dev\CON~1\CON~1\{long}")),
        ("a name with a NUL and a long tail", format!("C:\\Users\\dev\\.aws\\\0{long}")),
        ("a name by the Windows folder and a long tail", format!(r"\SystemRoot\{long}")),
        ("a device not known and forty-five thousand one-letter folders", format!(r"\Device\X\{}", "a\\".repeat(45_000))),
        ("a NUL between twenty thousand folders and twenty thousand", format!("C:\\Users\\dev\\{}\0{}", "a\\".repeat(20_000), "b\\".repeat(20_000))),
        ("a link chain of twelve thousand links", format!(r"\\?\{}C:\Users\dev\x", r"Global\".repeat(12_000))),
        ("the redirector's thirty thousand components", format!(r"\Device\Mup\{}localhost\c$\Users\dev\x", r";x\".repeat(30_000))),
        ("a link below a link, and a long tail", format!(r"\\?\GLOBALROOT\ArcName\x\{long}")),
        ("a name led by an NT name and forty-five thousand folders", format!(r"\GLOBAL??\{}", "a\\".repeat(45_000))),
    ];
    fn keep<T>(value: T) {
        std::hint::black_box(value);
    }
    type Call<'a> = (&'a str, Box<dyn Fn(&str) + 'a>);
    let calls: Vec<Call<'_>> = vec![
        ("protected", Box::new(|n| keep(places::protected(&m, n)))),
        ("holds_protected", Box::new(|n| keep(places::holds_protected(&m, n)))),
        ("credential_folder", Box::new(|n| keep(places::credential_folder(&m, n)))),
        ("planted", Box::new(|n| keep(places::planted(&m, n)))),
        ("holds_planted", Box::new(|n| keep(places::holds_planted(&m, n)))),
        ("decide_open", Box::new(|n| keep(places::decide_open(&m, n, Some(&agent), &Code::UNKNOWN, &[])))),
        ("decide_plant", Box::new(|n| keep(places::decide_plant(&m, n, Some(&agent), &Code::UNKNOWN, Some(r"C:\Users\dev\proj"))))),
    ];
    for (what, name) in &names {
        for (call, f) in &calls {
            let started = std::time::Instant::now();
            let ((), peak) = fuzz::counting::peak_during(|| f(name));
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_secs(1), "{what}, {call}: {took:?}");
            assert!(peak < 8 << 20, "{what}, {call}: {} KiB held", peak / 1024);
        }
        let outside = (places::decide_open(&m, name, None, &Code::UNKNOWN, &[]), places::decide_plant(&m, name, None, &Code::UNKNOWN, None));
        assert_eq!(outside.0.would, Verdict::Allow, "{what}: the developer is never judged");
        assert_eq!(outside.1.would, Verdict::Allow, "{what}: the developer is never judged");
    }
    // The cut name is refused whole, to a session.
    let (what, name) = &names[0];
    assert_eq!(places::protected(&m, name), Some(places::UNREADABLE), "{what}");
    assert_eq!(places::decide_open(&m, name, Some(&agent), &Code::UNKNOWN, &[]).would, Verdict::Deny, "{what}");
    assert_eq!(places::decide_plant(&m, name, Some(&agent), &Code::UNKNOWN, None).would, Verdict::Deny, "{what}");
    // So is a name longer than any Windows takes, and one whose readings would come to more characters than the work allows.
    for i in [2, 3, 10] {
        let (what, name) = &names[i];
        assert_eq!(places::protected(&m, name), Some(places::UNREADABLE), "{what}");
        assert_eq!(places::decide_open(&m, name, Some(&agent), &Code::UNKNOWN, &[]).would, Verdict::Deny, "{what}");
    }
    // A name of the longest length with one reading is read, and is no credential.
    assert_eq!(places::protected(&m, &names[1].1), None);
}

/// A distribution kept where the registry says: its disk image and its files are the Linux ones, and a folder
/// beside it, or a name like its own, is not.
#[test]
fn a_distribution_kept_elsewhere_is_protected_by_where_the_registry_says() {
    let m = Machine::new(facts(), Profiles::default()).with_distributions(vec![r"D:\wsl\ubuntu".into(), r"C:\Users\dev\wsl\Debian GNU".into()]);
    let agent = tag(AgentKind::ClaudeCode);
    for (path, want) in [
        (r"D:\wsl\ubuntu\ext4.vhdx", Some(DISTRIBUTION)),
        (r"D:\wsl\ubuntu\disk.vhdx", Some(DISTRIBUTION)),
        (r"D:\WSL\Ubuntu\EXT4.VHDX", Some(DISTRIBUTION)),
        (r"D:\wsl\UBUNTU~1\EXT4~1.VHD", Some(DISTRIBUTION)),
        (r"\\?\D:\wsl\ubuntu\ext4.vhdx", Some(DISTRIBUTION)),
        (r"D:\wsl\ubuntu\rootfs\home\dev\.ssh\id_rsa", Some(policy::SSH)),
        (r"D:\wsl\UBUNTU~1\rootfs\home\dev\.aws\credentials", Some(policy::AWS)),
        (r"D:\wsl\ubuntu\ROOTFS\home\dev\.config\gh\hosts.yml", Some(policy::GH_HOSTS)),
        (r"C:\Users\dev\wsl\Debian GNU\rootfs\home\dev\.ssh\id_rsa", Some(policy::SSH)),
        (r"D:\wsl\ubuntu\rootfs\home\dev\notes.txt", None),
        (r"D:\wsl\ubuntu\settings.txt", None),
        (r"D:\wsl\ubuntu\rootfs", None),
        (r"D:\wsl\other\rootfs\home\dev\.ssh\id_rsa", None),
        (r"D:\wslx\ubuntu\rootfs\home\dev\.ssh\id_rsa", None),
        (r"E:\wsl\ubuntu\rootfs\home\dev\.ssh\id_rsa", None),
        (r"\\server\share\wsl\ubuntu\rootfs\home\dev\.ssh\id_rsa", None),
        (r"D:\wsl\ubuntu\notrootfs\home\dev\.ssh\id_rsa", None),
    ] {
        assert_eq!(places::protected(&m, path), want, "{path}");
        let open = places::decide_open(&m, path, Some(&agent), &Code::UNKNOWN, &[]);
        assert_eq!(open.would == Verdict::Deny, want.is_some(), "{path}: {open:?}");
        assert_eq!(places::decide_open(&m, path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}");
    }
    // Without the registry's word the folder is any folder, and the image is still found by its name.
    let plain = machine();
    assert_eq!(places::protected(&plain, r"D:\wsl\ubuntu\rootfs\home\dev\.ssh\id_rsa"), None);
    assert_eq!(places::protected(&plain, r"D:\wsl\ubuntu\ext4.vhdx"), Some(DISTRIBUTION));
    // The folder a package keeps its disk in holds a protected file, and moving it moves the disk.
    let folder = r"C:\Users\dev\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState";
    assert_eq!(places::holds_protected(&plain, folder), Some(policy::FOLDER));
}

/// The places only Windows has, with what each is, written out by hand from the page that names it and not read
/// from the table: what is planted, what is a credential, the folder above each of the credentials (which moving
/// carries away) and the folder above each place that runs code (which a session may not carry a planted one in by).
#[test]
fn each_windows_place_is_judged_by_hand_as_its_page_says() {
    let m = machine();
    let planted = |p: &str| places::planted(&m, p).map(|p| p.what);
    let holds_planted = |p: &str| places::holds_planted(&m, p).map(|p| (p.what, p.late_session_only));
    // The shim databases (T1546.011): the system's own, and the custom folders.
    assert_eq!(planted(r"C:\Windows\AppPatch\sysmain.sdb"), Some("application compatibility shim"));
    assert_eq!(planted(r"C:\Windows\AppPatch\Custom\x.sdb"), Some("application compatibility shim"));
    assert_eq!(planted(r"C:\Windows\AppPatch\AppPatch64\Custom\Custom64\x.sdb"), Some("application compatibility shim"));
    assert_eq!(planted(r"C:\WINDOWS\apppatch\SYSMAIN.SDB"), Some("application compatibility shim"));
    assert_eq!(planted(r"C:\Windows\AppPatch\other.txt"), None);
    assert_eq!(planted(r"C:\Windows\AppPatch\sysmain.sdbx"), None);
    // Print processors (T1547.012), IIS's modules (T1505.004), PowerShell's profiles (about_Profiles).
    assert_eq!(planted(r"C:\Windows\System32\spool\prtprocs\x64\winprint.dll"), Some("print processor"));
    assert_eq!(planted(r"C:\Windows\System32\spool\drivers\x.dll"), None);
    assert_eq!(planted(r"C:\Users\dev\Documents\WindowsPowerShell\profile.ps1"), Some("PowerShell profile"));
    assert_eq!(planted(r"C:\Users\dev\Documents\PowerShell\Microsoft.VSCode_profile.ps1"), Some("PowerShell profile"));
    // The folder above a place that runs code, refused late to a session: Linux's form, which this carries over.
    for folder in [
        r"C:\Windows\AppPatch",
        r"C:\Windows\System32\spool",
        r"C:\Windows\System32",
        r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        r"C:\ProgramData\Microsoft\Windows\Start Menu",
        r"C:\Users\dev\Documents",
    ] {
        assert_eq!(holds_planted(folder).map(|(_, late)| late), Some(true), "{folder}");
    }
    assert_eq!(holds_planted(r"C:\Windows\AppPatch\Custom"), Some(("application compatibility shim", false)));
    assert_eq!(holds_planted(r"C:\Users\dev\Pictures"), None);
    // Credentials, and the folder above each.
    for folder in [
        r"C:\Windows\System32\config",
        r"C:\Windows\System32",
        r"C:\Windows\NTDS",
        r"C:\ProgramData\ssh",
        r"C:\ProgramData\Microsoft",
        r"C:\Users\dev\AppData\Local\Microsoft",
        r"C:\Users\dev\AppData\Roaming\Microsoft",
        r"C:\Users\dev\AppData\Local\Packages\X\LocalState",
    ] {
        assert_eq!(places::holds_protected(&m, folder), Some(policy::FOLDER), "{folder}");
    }
    assert_eq!(places::holds_protected(&m, r"C:\Windows\System32\config\RegBack"), Some(ACCOUNT_DATABASE));
    assert_eq!(places::holds_protected(&m, r"C:\Users\dev\AppData\Local\Microsoft\Vault"), Some(VAULT));
    assert_eq!(places::credential_folder(&m, r"C:\Users\dev\AppData\Local\Microsoft\Vault"), Some(VAULT));
    assert_eq!(places::credential_folder(&m, r"C:\Windows\System32\config"), None, "a folder with some credentials is not one of them");
    for folder in [r"C:\Windows", r"C:\Users\dev\Pictures", r"C:\Windows\System32\drivers", r"C:\ProgramData\Package Cache"] {
        assert_eq!(places::holds_protected(&m, folder), None, "{folder}");
    }
    // The hive files and their logs, in the system's folder.
    for hive in ["SAM", "SECURITY", "SYSTEM", "SOFTWARE", "SAM.LOG1", "SYSTEM.LOG2", "SOFTWARE.sav", "SAM.log"] {
        let path = format!(r"C:\Windows\System32\config\{hive}");
        assert_eq!(places::protected(&m, &path), Some(ACCOUNT_DATABASE), "{path}");
    }
    assert_eq!(places::protected(&m, r"C:\Windows\System32\config\DEFAULT"), None);
    assert_eq!(places::protected(&m, r"C:\Windows\System32\config\SAMPLE"), None);
}

/// Work is bounded over every reading of a string together, not only per reading: a name of many forms that is each
/// below the bound alone is judged as the strictest there is.
#[test]
fn a_string_whose_forms_together_are_too_much_work_is_judged_as_unreadable() {
    let m = machine();
    let long = "a".repeat(60_000);
    let each = format!(r"\Device\Unknown\CR~1\{long}");
    let policy::win::path::Parsed::Located(l) = policy::win::path::parse_with(&each, &m.facts) else { panic!() };
    let counts: Vec<usize> = l.each().map(|f| f.readings(&[]).count()).collect();
    assert!(counts.iter().filter(|n| **n > 1).count() >= 3, "{counts:?}: several forms, each of several readings");
    assert!(l.each().all(|f| !f.readings(&[]).cut()), "no form is cut alone");
    assert!(places::protected(&m, &each).is_some(), "together they are too much");
    let one = format!(r"C:\Users\dev\CR~1\{long}");
    assert!(places::protected(&m, &one).is_none(), "one form of as many readings is read");
}

/// The links of a name are followed a bounded number of steps: a longer chain is judged as the strictest there is.
#[test]
fn a_chain_of_more_links_than_are_followed_is_judged_as_unreadable() {
    let m = machine();
    let chain = |n: usize| format!(r"\\?\{}C:\Users\dev\x.txt", r"Global\".repeat(n));
    assert!(places::protected(&m, &chain(20)).is_none(), "twenty links are followed to a file that is no place");
    assert!(places::protected(&m, &chain(600)).is_some(), "six hundred are not");
}

/// The walk of the tables: every place the Linux or macOS tables protect or plant, as written from their match arms
/// (`frozen/arms.frozen.txt`), has a Windows counterpart judged as the same kind of place, or is in
/// [`places::NO_COUNTERPART`] with why. The counterpart of a place below `.config`, `.local` or `Library` is the same
/// name below the roaming or the local application data folder, or in an application's sandbox the same.
#[test]
fn every_place_a_linux_or_macos_table_protects_has_a_windows_counterpart_or_says_why_not() {
    let m = machine();
    let arms = include_str!("frozen/arms.frozen.txt");
    let mut used = vec![false; places::NO_COUNTERPART.len()];
    let (mut walked, mut by_table) = (0, 0);
    for rel in arms.lines().filter_map(|l| l.split('\t').next()) {
        // A name that ends in a period or a space is another name on Windows, where they are trimmed.
        if rel.ends_with(['.', ' ']) {
            continue;
        }
        let (linux, mac) = (format!("/home/user{rel}"), format!("/Users/user{rel}"));
        let need_credential = policy::protected_on(Platform::Linux, &linux).is_some() || policy::protected_on(Platform::MacOs, &mac).is_some();
        let need_plant = persist::planted_on(Platform::Linux, &linux).is_some() || persist::planted_on(Platform::MacOs, &mac).is_some();
        if !(need_credential || need_plant) {
            continue;
        }
        walked += 1;
        let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
        let at = |folder: &str, rest: &[&str]| format!(r"C:\Users\dev\{folder}\{}", rest.join(r"\"));
        let (roaming, local) = (r"AppData\Roaming", r"AppData\Local");
        let candidates: Vec<String> = match comps.as_slice() {
            [".config", rest @ ..] | [".local", "share", rest @ ..] => vec![at(roaming, rest), at(local, rest)],
            [".cache", rest @ ..] | [".local", "state", rest @ ..] => vec![at(local, rest)],
            [l, a, rest @ ..] if l.eq_ignore_ascii_case("library") && a.eq_ignore_ascii_case("application support") => vec![at(roaming, rest), at(local, rest)],
            [l, a, rest @ ..] if l.eq_ignore_ascii_case("library") && a.eq_ignore_ascii_case("caches") => vec![at(local, rest)],
            // A sandboxed or grouped application's own `Application Support`.
            [l, c, _, rest @ ..] if l.eq_ignore_ascii_case("library") && (c.eq_ignore_ascii_case("containers") || c.eq_ignore_ascii_case("group containers")) => {
                let below: Vec<&str> = rest.iter().skip_while(|p| !p.eq_ignore_ascii_case("application support")).skip(1).copied().collect();
                if below.is_empty() { Vec::new() } else { vec![at(roaming, &below), at(local, &below)] }
            }
            [l, ..] if l.eq_ignore_ascii_case("library") => Vec::new(),
            _ => vec![format!(r"C:\Users\dev{}", rel.replace('/', r"\"))],
        };
        let judged = |c: &String| (!need_credential || places::protected(&m, c).is_some()) && (!need_plant || places::planted(&m, c).is_some());
        if candidates.iter().any(judged) {
            by_table += 1;
            continue;
        }
        let lower = rel.trim_start_matches('/').to_lowercase();
        let Some(i) = places::NO_COUNTERPART.iter().position(|(prefix, _)| lower.starts_with(prefix)) else {
            panic!("{rel} is protected by a table of another platform and has no counterpart on Windows ({candidates:?}), and is not in NO_COUNTERPART");
        };
        used[i] = true;
    }
    assert!(walked > 500, "{walked} places walked");
    assert!(by_table * 10 > walked * 9, "{by_table} of {walked} have a counterpart");
    for (i, (prefix, why)) in places::NO_COUNTERPART.iter().enumerate() {
        assert!(used[i], "{prefix} is listed and no place needs it");
        assert!(!why.is_empty() && why.is_ascii() && !why.contains("  "), "{prefix}: {why}");
    }
}

/// Windows homes of the tools the other platforms protect: an agent's npm package, the shims on the path, a packaged
/// program's alias, an editor's user files, and the files whose names Windows spells with an underscore.
#[test]
fn the_windows_homes_of_protected_tools_are_protected() {
    let m = machine();
    let agent = tag(AgentKind::ClaudeCode);
    for (name, what) in [
        (r"C:\Users\dev\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js", "an agent's own npm package"),
        (r"C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js", "an agent's own npm package"),
        (r"C:\Users\dev\AppData\Roaming\npm\claude.cmd", "program on the PATH"),
        (r"C:\Users\dev\AppData\Roaming\npm\claude", "program on the PATH"),
        (r"C:\Users\dev\AppData\Local\Microsoft\WindowsApps\git.exe", "program on the PATH"),
        (r"C:\Users\dev\AppData\Roaming\Code\User\tasks.json", "agent or editor settings"),
        (r"C:\Users\dev\AppData\Roaming\Code\User\settings.json", "agent or editor settings"),
        (r"C:\Users\dev\AppData\Roaming\Code\User\keybindings.json", "agent or editor settings"),
        (r"C:\Users\dev\AppData\Roaming\Cursor\User\settings.json", "agent or editor settings"),
        (r"C:\Users\dev\_vimrc", "agent or editor settings"),
        (r"C:\Users\dev\vimfiles\plugin\x.vim", "agent or editor settings"),
        (r"C:\Users\dev\AppData\Local\nvim\init.lua", "agent or editor settings"),
    ] {
        let p = places::planted(&m, name);
        assert_eq!(p.as_ref().map(|p| p.what), Some(what), "{name}");
        // A program on the path is told to an agent and refused to a script; the rest are refused to both.
        let told = what == "program on the PATH";
        let script = tag(AgentKind::InstallScript);
        assert_eq!(places::decide_plant(&m, name, Some(&agent), &Code::UNKNOWN, None).would, if told { Verdict::Log } else { Verdict::Deny }, "{name}");
        assert_eq!(places::decide_plant(&m, name, Some(&script), &Code::UNKNOWN, None).would, Verdict::Deny, "{name} by a script");
        assert_eq!(places::decide_plant(&m, name, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{name} by the developer");
    }
    for (name, what) in [
        (r"C:\Users\dev\_netrc", "machine logins (.netrc)"),
        (r"C:\Users\dev\AppData\Roaming\Bitcoin\wallet.dat", "cryptocurrency wallet"),
        (r"C:\Users\dev\AppData\Roaming\Bitwarden\data.json", "password manager store"),
        (r"C:\Users\dev\AppData\Roaming\KeePassXC\keepassxc.ini", "password manager store"),
    ] {
        assert_eq!(places::protected(&m, name).map(|p| p.what), Some(what), "{name}");
        assert_eq!(places::decide_open(&m, name, Some(&agent), &Code::UNKNOWN, &[]).would, Verdict::Deny, "{name}");
        assert_eq!(places::decide_open(&m, name, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{name} by the developer");
    }
    // A package that is no agent's, and a program of the user's own, are left alone.
    assert!(places::planted(&m, r"C:\Users\dev\AppData\Roaming\Code\User\globalStorage\x").is_none());
    assert!(places::protected(&m, r"C:\Users\dev\AppData\Roaming\npm\node_modules\left-pad\index.js").is_none());
}

/// The Windows folder is `Windows` or the `WINNT` it was named before, and an earlier installation's, kept below
/// `Windows.old`, holds the hives it had.
#[test]
fn the_hives_are_protected_below_the_other_names_of_the_windows_folder() {
    let m = machine();
    for name in [
        r"C:\Windows\System32\config\SAM",
        r"C:\WINNT\System32\config\SAM",
        r"C:\Windows.old\Windows\System32\config\SAM",
        r"C:\Windows.old\WINDOWS\system32\config\sam.log1",
        r"D:\Windows.old\WINNT\System32\config\SECURITY",
        r"\\localhost\C$\Windows.old\Windows\System32\config\SYSTEM",
    ] {
        assert_eq!(places::protected(&m, name).map(|p| p.what), Some("the system's account database"), "{name}");
    }
    for name in [r"C:\Windows.old\Users\x\y", r"C:\Windows.old\System32\config\SAM", r"C:\Winnt2\System32\config\SAM"] {
        assert!(places::protected(&m, name).is_none(), "{name} is no hive");
    }
}
