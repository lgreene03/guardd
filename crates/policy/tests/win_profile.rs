//! Whose folder a name lies in: accounts' profiles, known folders moved away
//! from them, the shared folders and the system account's, in every spelling.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[path = "common/spelling.rs"]
mod spelling;

use policy::win::path::{Facts, Parsed, parse_with};
use policy::win::profile::{Account, Kind, Known, Profiles, Where};
use spelling::{Place, Transform, in_order, transforms};

/// The pages the rules come from, under learn.microsoft.com/en-us/.
const KNOWN_FOLDERS: &str = "windows/win32/shell/knownfolderid";
const MOVABLE: &str = "windows/win32/shell/known-folders";
const TEMPLATE: &str = "windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile";
const SYSTEM: &str = "defender-endpoint/microsoft-defender-antivirus-exclusions-overview";
const JUNCTIONS: &str = "previous-versions/bb756982(v=msdn.10)";
const UNVERIFIED: &str = "unverified";

fn facts() -> Facts {
    Facts {
        volumes: vec![("harddiskvolume3".into(), 'c'), ("harddiskvolume4".into(), 'd'), ("volume{b75e2c83-0000-0000-0000-602f00000000}".into(), 'c')],
        machine: vec!["devbox".into()],
    }
}

const DEV: &str = "S-1-5-21-1-2-3-1001";
const ANN: &str = "S-1-5-21-1-2-3-1002";
const JOSE: &str = "S-1-5-21-1-2-3-1003";
const BOB: &str = "S-1-5-21-1-2-3-1004";

fn account(sid: &str, name: &str, profile: &str, redirected: Vec<(Known, &str)>) -> Account {
    Account { sid: sid.into(), name: name.into(), profile: profile.into(), redirected: redirected.into_iter().map(|(k, p)| (k, p.to_owned())).collect() }
}

/// A machine with four accounts: one in the default layout, one on another
/// drive with Documents moved, one with a space and an accent in its name and
/// OneDrive holding two folders, and one roaming on a share with its
/// application data and its Startup folder moved.
fn machine() -> Profiles {
    Profiles::new(
        r"C:\Users",
        r"C:\ProgramData",
        r"C:\Windows\System32\config\systemprofile",
        vec![
            account(DEV, "dev", r"C:\Users\dev", vec![]),
            account(ANN, "ann", r"D:\Profiles\Ann", vec![(Known::Documents, r"D:\Docs")]),
            account(
                JOSE,
                "Jos\u{e9} Garc\u{ed}a",
                "C:\\Users\\Jos\u{e9} Garc\u{ed}a",
                vec![(Known::Documents, "C:\\Users\\Jos\u{e9} Garc\u{ed}a\\OneDrive\\Documents"), (Known::Desktop, "C:\\Users\\Jos\u{e9} Garc\u{ed}a\\OneDrive\\Desktop")],
            ),
            account(BOB, "bob", r"\\fs\profiles$\bob", vec![(Known::RoamingAppData, r"\\fs\profiles$\bob\AppData\Roaming"), (Known::Startup, r"\\fs\startup$\bob")]),
        ],
    )
}

#[derive(Clone, Copy)]
enum Spec {
    Account(&'static str),
    Unlisted(&'static str),
    Template,
    System,
    Public,
    ProgramData,
}

fn resolve(profiles: &Profiles, spec: Spec, rest: &str) -> Where {
    let kind = match spec {
        Spec::Account(name) => Kind::Account(profiles.accounts().iter().position(|a| a.name == name).unwrap_or_else(|| panic!("{name}"))),
        Spec::Unlisted(name) => Kind::Unlisted(name.to_owned()),
        Spec::Template => Kind::Template,
        Spec::System => Kind::SystemProfile,
        Spec::Public => Kind::Public,
        Spec::ProgramData => Kind::ProgramData,
    };
    Where { kind, rest: rest.split('/').filter(|c| !c.is_empty()).map(str::to_owned).collect() }
}

struct Row {
    input: &'static str,
    /// Every place it lies in, and no other.
    wants: Vec<(Spec, &'static str)>,
    /// Its spellings are tried too: the rest names only what the vocabulary holds.
    spellings: bool,
    source: String,
}

fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    let mut add = |input: &'static str, wants: Vec<(Spec, &'static str)>, spellings: bool, page: &str, rule: &str| rows.push(Row { input, wants, spellings, source: format!("{page}: {rule}") });
    use Spec::*;
    // The default layout.
    add(r"C:\Users\dev\.aws\credentials", vec![(Account("dev"), ".aws/credentials")], true, KNOWN_FOLDERS, "FOLDERID_Profile, %SystemDrive%\\Users\\%USERNAME%");
    add(r"C:\Users\dev", vec![(Account("dev"), "")], false, KNOWN_FOLDERS, "FOLDERID_Profile");
    add(r"C:\Users\dev\AppData\Local\Microsoft\Vault\Policy.vpol", vec![(Account("dev"), "appdata/local/microsoft/vault/policy.vpol")], false, KNOWN_FOLDERS, "FOLDERID_LocalAppData, %USERPROFILE%\\AppData\\Local");
    add(r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\StartUp\run.cmd", vec![(Account("dev"), "appdata/roaming/microsoft/windows/start menu/programs/startup/run.cmd")], false, KNOWN_FOLDERS, "FOLDERID_Startup");
    add(r"C:\Users\dev\AppData\LocalLow\x", vec![(Account("dev"), "appdata/locallow/x")], false, KNOWN_FOLDERS, "FOLDERID_LocalAppDataLow");
    add(r"C:\Users\dev\Documents\Enpass\v", vec![(Account("dev"), "documents/enpass/v")], true, KNOWN_FOLDERS, "FOLDERID_Documents");
    add(r"C:\Users\dev\.ssh\id_rsa", vec![(Account("dev"), ".ssh/id_rsa")], true, KNOWN_FOLDERS, "FOLDERID_Profile");
    // Another drive, and a known folder moved to a third place.
    add(r"D:\Profiles\Ann\.ssh\id_rsa", vec![(Account("ann"), ".ssh/id_rsa")], true, KNOWN_FOLDERS, "the profile is the machine's to say: another drive");
    add(r"D:\Docs\Enpass\v", vec![(Account("ann"), "documents/enpass/v")], true, MOVABLE, "Many known folders can be redirected to new locations");
    add(r"D:\Profiles\Ann\Documents\x", vec![(Account("ann"), "documents/x")], true, KNOWN_FOLDERS, "FOLDERID_Documents, its default place is still the profile's");
    // Spaces and accents, and an alias of such a name.
    add("C:\\Users\\Jos\u{e9} Garc\u{ed}a\\.aws\\credentials", vec![(Account("Jos\u{e9} Garc\u{ed}a"), ".aws/credentials")], true, KNOWN_FOLDERS, "FOLDERID_Profile: the account's name as it is");
    add("C:\\USERS\\JOS\u{c9} GARC\u{cd}A\\.AWS\\CREDENTIALS", vec![(Account("Jos\u{e9} Garc\u{ed}a"), ".aws/credentials")], false, "windows/win32/fileio/naming-a-file", "Naming Conventions, case");
    add(r"C:\Users\JOSGAR~1\.aws\credentials", vec![(Account("Jos\u{e9} Garc\u{ed}a"), ".aws/credentials")], false, "windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name", "a letter outside ASCII is discarded from the alias");
    add(r"C:\Users\JOS_GA~1\.aws\credentials", vec![(Account("Jos\u{e9} Garc\u{ed}a"), ".aws/credentials")], false, "windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name", "a character not valid in a short name is an underscore");
    add("C:\\Users\\JOS\u{c9}GA~1\\.aws\\credentials", vec![(Account("Jos\u{e9} Garc\u{ed}a"), ".aws/credentials")], false, "windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name", "an extended character may become part of the alias");
    // OneDrive: a known folder moved below the profile is read both ways.
    add(
        "C:\\Users\\Jos\u{e9} Garc\u{ed}a\\OneDrive\\Documents\\Enpass\\v",
        vec![(Account("Jos\u{e9} Garc\u{ed}a"), "onedrive/documents/enpass/v"), (Account("Jos\u{e9} Garc\u{ed}a"), "documents/enpass/v")],
        false,
        MOVABLE,
        "Many known folders can be redirected to new locations",
    );
    add(
        "C:\\Users\\Jos\u{e9} Garc\u{ed}a\\OneDrive\\Desktop\\Notes",
        vec![(Account("Jos\u{e9} Garc\u{ed}a"), "onedrive/desktop/notes"), (Account("Jos\u{e9} Garc\u{ed}a"), "desktop/notes")],
        false,
        MOVABLE,
        "Many known folders can be redirected to new locations",
    );
    // A roaming profile on a share.
    add(r"\\fs\profiles$\bob\x", vec![(Account("bob"), "x")], false, KNOWN_FOLDERS, "the profile is the machine's to say: a share");
    add(r"\\FS\PROFILES$\BOB\AppData\Roaming\y", vec![(Account("bob"), "appdata/roaming/y")], false, MOVABLE, "Many known folders can be redirected to new locations");
    add(r"\\fs\startup$\bob\run.cmd", vec![(Account("bob"), "appdata/roaming/microsoft/windows/start menu/programs/startup/run.cmd")], false, KNOWN_FOLDERS, "FOLDERID_Startup, moved to another share");
    // The folders accounts share, and the system's.
    add(r"C:\Users\Public\guard-check\agent-cmd.exe", vec![(Public, "guard-check/agent-cmd.exe")], false, KNOWN_FOLDERS, "FOLDERID_Public, %SystemDrive%\\Users\\Public");
    add(r"C:\Users\Default\AppData\Roaming\x", vec![(Template, "appdata/roaming/x")], false, TEMPLATE, "the default user profile is a template for each new user");
    add(r"C:\Users\Default\NTUSER.DAT", vec![(Template, "ntuser.dat")], false, TEMPLATE, "C:\\Users\\Default\\NTUSER.DAT is the template's registry hive");
    add(r"C:\Users\Default User\x", vec![(Template, "x")], false, UNVERIFIED, "the old name of the default profile, a link");
    add(r"C:\Windows\System32\config\systemprofile\AppData\Local\x", vec![(System, "appdata/local/x")], false, SYSTEM, "under LocalSystem, %USERPROFILE% is C:\\Windows\\System32\\config\\systemprofile");
    add(r"C:\ProgramData\ssh\administrators_authorized_keys", vec![(ProgramData, "ssh/administrators_authorized_keys")], false, KNOWN_FOLDERS, "FOLDERID_ProgramData, %SystemDrive%\\ProgramData");
    add(r"C:\Users\All Users\ssh\x", vec![(ProgramData, "ssh/x")], false, UNVERIFIED, "the old name of the program data folder, a link");
    // A folder the list does not hold.
    add(r"C:\Users\stale\.aws\credentials", vec![(Unlisted("stale"), ".aws/credentials")], false, UNVERIFIED, "a profile the sensor's list lacks is judged as one");
    add(r"C:\Users\STALE", vec![(Unlisted("stale"), "")], false, UNVERIFIED, "a profile the sensor's list lacks is judged as one");
    // Other spellings of the same.
    add(r"\\?\C:\Users\dev\.aws\credentials", vec![(Account("dev"), ".aws/credentials")], false, "windows/win32/fileio/naming-a-file", "the \\\\?\\ prefix");
    add(r"\Users\dev\.aws\credentials", vec![(Account("dev"), ".aws/credentials")], false, "dotnet/standard/io/file-path-formats", "relative from the root of the current drive");
    add(r"\\localhost\c$\Users\dev\.aws\credentials", vec![(Account("dev"), ".aws/credentials")], false, "dotnet/standard/io/file-path-formats", "\\\\LOCALHOST\\c$\\ is the root of drive C");
    add(r"\Device\HarddiskVolume3\Users\dev\.aws\credentials", vec![(Account("dev"), ".aws/credentials")], false, "windows/win32/fileio/naming-a-file", "NT Namespaces, a volume's device");
    add(r"C:\Users\dev\.aws\credentials::$DATA", vec![(Account("dev"), ".aws/credentials")], false, "windows/win32/fileio/file-streams", "filename::$DATA is the file");
    // The legacy folders that are links, in the profile and beside it: each is read as itself and as what it leads to.
    let dev = || Account("dev");
    add(r"C:\Documents and Settings\dev\.aws\credentials", vec![(dev(), ".aws/credentials")], false, JUNCTIONS, "C:\\Documents and Settings is a junction point that points to C:\\Users");
    add(r"C:\Documents and Settings\dev\Application Data\x", vec![(dev(), "application data/x"), (dev(), "appdata/roaming/x")], false, JUNCTIONS, "Documents and Settings\\<username>\\Application Data to Users\\<username>\\AppData\\Roaming");
    add(r"C:\Users\dev\Application Data\Microsoft\Vault\x", vec![(dev(), "application data/microsoft/vault/x"), (dev(), "appdata/roaming/microsoft/vault/x")], false, JUNCTIONS, "Application Data to AppData\\Roaming");
    add(r"C:\Users\dev\Start Menu\Programs\Startup\x.lnk", vec![(dev(), "start menu/programs/startup/x.lnk"), (dev(), "appdata/roaming/microsoft/windows/start menu/programs/startup/x.lnk")], false, JUNCTIONS, "StartMenu to Roaming\\Microsoft\\Windows\\StartMenu");
    add(r"C:\Users\dev\Local Settings\Microsoft\Vault\x", vec![(dev(), "local settings/microsoft/vault/x"), (dev(), "appdata/local/microsoft/vault/x")], false, JUNCTIONS, "Local Settings to AppData\\Local");
    add(
        r"C:\Users\dev\Local Settings\Application Data\Microsoft\Vault\x",
        vec![(dev(), "local settings/application data/microsoft/vault/x"), (dev(), "appdata/local/application data/microsoft/vault/x"), (dev(), "appdata/local/microsoft/vault/x")],
        false,
        JUNCTIONS,
        "Local Settings\\Application Data to AppData\\Local",
    );
    add(r"C:\Users\dev\My Documents\Enpass\v", vec![(dev(), "my documents/enpass/v"), (dev(), "documents/enpass/v")], false, JUNCTIONS, "My Documents to Documents");
    add(r"C:\Users\dev\Documents\My Music\x", vec![(dev(), "documents/my music/x"), (dev(), "music/x")], false, JUNCTIONS, "My Documents\\My Music to Music");
    add(r"C:\Users\dev\SendTo\x", vec![(dev(), "sendto/x"), (dev(), "appdata/roaming/microsoft/windows/send to/x")], false, JUNCTIONS, "SendTo to Roaming\\Microsoft\\Windows\\Send To");
    add(r"C:\Documents and Settings\Default User\Application Data\x", vec![(Template, "application data/x"), (Template, "appdata/roaming/x")], false, JUNCTIONS, "Default User\\Application Data to Users\\Default\\AppData\\Roaming");
    add(r"C:\ProgramData\Start Menu\Programs\Startup\x.cmd", vec![(ProgramData, "start menu/programs/startup/x.cmd"), (ProgramData, "microsoft/windows/start menu/programs/startup/x.cmd")], false, JUNCTIONS, "ProgramData\\Start Menu to ProgramData\\Microsoft\\Windows\\StartMenu");
    add(r"C:\ProgramData\Application Data\ssh\x", vec![(ProgramData, "application data/ssh/x"), (ProgramData, "ssh/x")], false, JUNCTIONS, "ProgramData\\Application Data to ProgramData");
    add(r"C:\ProgramData\Desktop\x", vec![(ProgramData, "desktop/x"), (Public, "desktop/x")], false, JUNCTIONS, "ProgramData\\Desktop to Users\\Public\\Desktop");
    add(r"C:\Users\All Users\Start Menu\x", vec![(ProgramData, "start menu/x"), (ProgramData, "microsoft/windows/start menu/x")], false, JUNCTIONS, "Users\\All Users to ProgramData, then Start Menu");
    add(r"C:\Documents and Settings\All Users\Application Data\ssh\x", vec![(ProgramData, "application data/ssh/x"), (ProgramData, "ssh/x")], false, JUNCTIONS, "Documents and Settings to Users, All Users to ProgramData, Application Data to ProgramData");
    add(r"C:\Users\Public\Documents\My Pictures\x", vec![(Public, "documents/my pictures/x"), (Public, "pictures/x")], false, JUNCTIONS, "Users\\Public\\Documents\\My Pictures to Users\\Public\\Pictures");
    // No junction of that name below it.
    add(r"C:\Users\dev\Documents\Application Data\x", vec![(dev(), "documents/application data/x")], false, JUNCTIONS, "a link is where the page puts it");
    add(r"C:\Users\dev\x\Application Data\y", vec![(dev(), "x/application data/y")], false, JUNCTIONS, "a link is where the page puts it");
    // No profile and no shared folder.
    for (input, rule) in [
        (r"C:\Program Files\x", "FOLDERID_ProgramFiles is not a profile"),
        (r"C:\Users", "the users folder itself is no one's"),
        (r"C:\Windows\System32\config\SAM", "the system's registry hives are not in a profile"),
        (r"D:\Users\dev\x", "the users folder is on C"),
        (r"E:\Docs\x", "a folder that no account moved a known folder to"),
        (r"\\other\profiles$\bob\x", "another share"),
        (r"C:\ProgramFiles\x", "a name is compared whole"),
        (r"C:\Windows\System32\config\systemprofile2\x", "a name is compared whole"),
    ] {
        add(input, vec![], false, KNOWN_FOLDERS, rule);
    }
    rows
}

fn locate(profiles: &Profiles, input: &str) -> Vec<Where> {
    match parse_with(input, &facts()) {
        Parsed::Located(l) => profiles.locate(&l).unwrap_or_else(|| panic!("{input:?} is cut")),
        other => panic!("{input:?} is {other:?}"),
    }
}

#[test]
fn each_place_resolves_to_the_folder_it_lies_in() {
    let profiles = machine();
    let rows = rows();
    for r in &rows {
        let got = locate(&profiles, r.input);
        let want: Vec<Where> = r.wants.iter().map(|(s, rest)| resolve(&profiles, *s, rest)).collect();
        let said = format!("{:?} ({})", r.input, r.source);
        assert_eq!(got.len(), want.len(), "{said}: {got:?}");
        for w in &want {
            assert!(got.contains(w), "{said}: {w:?} is not in {got:?}");
        }
    }
    assert!(rows.len() >= 40, "{} places", rows.len());
    assert!(rows.iter().any(|r| r.wants.len() == 2), "a place in two");
    assert!(rows.iter().filter(|r| r.wants.is_empty()).count() >= 8);
}

/// At the profile: a spelling transform of a place still lies where
/// the place does.
#[test]
fn a_spelling_transform_never_moves_a_place_out_of_its_folder() {
    let profiles = machine();
    let mut rng = fuzz::Rng::new(0x5052_4f46);
    let all = transforms();
    let mut tried = 0;
    for r in rows().iter().filter(|r| r.spellings) {
        let canonical = r.input;
        let want: Vec<Where> = r.wants.iter().map(|(s, rest)| resolve(&profiles, *s, rest)).collect();
        let place = Place::new(canonical);
        let mut spellings: Vec<String> = Vec::new();
        for root in place.roots() {
            spellings.push(format!("{root}{}", place.comps.join(r"\")));
        }
        for (_, t) in &all {
            let (mut p, mut sep) = (Place::new(canonical), String::from(r"\"));
            t(&mut p, &mut sep);
            spellings.push(p.render(&sep));
        }
        for _ in 0..60 {
            let (mut p, mut sep) = (Place::new(canonical), String::from(r"\"));
            let mut chosen: Vec<(&str, Transform)> = (0..1 + rng.below(3)).map(|_| all[rng.below(all.len())]).collect();
            in_order(&mut chosen);
            for (_, t) in chosen {
                t(&mut p, &mut sep);
            }
            let roots = place.roots();
            let mut spelt = p.render(&sep);
            spelt.replace_range(..p.root.len(), &roots[rng.below(roots.len())]);
            spellings.push(spelt);
        }
        for spelt in spellings {
            let got = locate(&profiles, &spelt);
            for w in &want {
                assert!(got.contains(w), "{spelt:?} should lie in {w:?}; it is in {got:?}");
            }
            tried += 1;
        }
    }
    assert!(tried > 600, "{tried}");
}

/// A session's write into another account's profile is judged as that
/// account's: the profile says whose it is.
#[test]
fn a_place_says_whose_it_is() {
    let profiles = machine();
    let own_of = |input: &str, sid: &str| {
        let places = locate(&profiles, input);
        assert_eq!(places.len(), 1, "{input}");
        (profiles.is_own(&places[0], sid), profiles.account(&places[0]).map(|a| a.name.clone()))
    };
    assert_eq!(own_of(r"C:\Users\dev\.aws\credentials", DEV), (Some(true), Some("dev".into())));
    assert_eq!(own_of(r"C:\Users\dev\.aws\credentials", ANN), (Some(false), Some("dev".into())), "another account's");
    assert_eq!(own_of(r"D:\Profiles\Ann\.ssh\id_rsa", DEV), (Some(false), Some("ann".into())));
    assert_eq!(own_of(r"D:\Docs\x", ANN), (Some(true), Some("ann".into())), "a known folder moved away is still the profile's");
    assert_eq!(own_of(r"C:\Users\dev\.aws\credentials", &DEV.to_lowercase()), (Some(true), Some("dev".into())), "a SID's letters are not case sensitive");
    // The shared folders and one no account owns have no owner.
    assert_eq!(own_of(r"C:\Users\Public\x", DEV), (None, None));
    assert_eq!(own_of(r"C:\Users\Default\x", DEV), (None, None));
    assert_eq!(own_of(r"C:\Users\stale\x", DEV), (None, None));
    // All four are homes but the shared ones.
    for (input, home) in [(r"C:\Users\dev\x", true), (r"C:\Users\stale\x", true), (r"C:\Users\Default\x", true), (r"C:\Windows\System32\config\systemprofile\x", true), (r"C:\Users\Public\x", false), (r"C:\ProgramData\x", false)] {
        assert!(locate(&profiles, input).iter().all(|w| w.is_home() == home), "{input}");
    }
}

#[test]
fn with_no_account_named_a_folder_in_the_users_folder_is_still_a_profile() {
    let profiles = Profiles::default();
    assert!(profiles.accounts().is_empty());
    let got = locate(&profiles, r"C:\Users\anyone\.ssh\id_rsa");
    assert_eq!(got, vec![Where { kind: Kind::Unlisted("anyone".into()), rest: vec![".ssh".into(), "id_rsa".into()] }]);
    assert_eq!(locate(&profiles, r"C:\Users\Public\x")[0].kind, Kind::Public);
    // A place the machine gives that names no folder leaves its rule out.
    let broken = Profiles::new("not absolute", r"C:\ProgramData", r"C:\Windows\System32\config\systemprofile", vec![]);
    assert_eq!(locate(&broken, r"C:\Users\anyone\x"), vec![]);
    assert_eq!(locate(&broken, r"C:\ProgramData\x")[0].kind, Kind::ProgramData);
}

/// A name of any length is placed in work bounded by it.
#[test]
fn a_long_name_is_placed_in_bounded_work() {
    let profiles = machine();
    let deep = format!(r"C:\Users\dev\{}", r"a\".repeat(500));
    let started = std::time::Instant::now();
    let got = locate(&profiles, &deep);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].rest.len(), 500);
    // More levels than a tree has are not read, and nothing is located.
    let deeper = format!(r"C:\Users\dev\{}", r"a\".repeat(16_000));
    let Parsed::Located(l) = parse_with(&deeper, &facts()) else { panic!() };
    assert!(profiles.locate(&l).is_none());
    let aliases = format!(r"C:\Users\{}", r"DEV~1\".repeat(500));
    assert!(profiles.locate(&match parse_with(&aliases, &facts()) { Parsed::Located(l) => l, _ => panic!() }).is_none_or(|w| w.len() <= 128));
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
}

#[test]
fn a_name_with_more_readings_than_are_made_is_located_nowhere() {
    let profiles = Profiles::default();
    let long = format!(r"C:\Users\dev\{}", "a".repeat(100_000));
    for name in [long.as_str(), r"C:\Users\dev\A~1\x", r"C:\Users\dev\A~1\B~1\C~1\D~1\x"] {
        let Parsed::Located(l) = parse_with(name, &facts()) else { panic!("{name:?}") };
        assert!(profiles.locate(&l).is_none(), "{:?} is cut", &name[..name.len().min(40)]);
    }
    let Parsed::Located(l) = parse_with(r"C:\Users\dev\x", &facts()) else { panic!() };
    assert!(profiles.locate(&l).is_some_and(|w| !w.is_empty()));
}

/// The junctions inside `Local Settings` that the page lists, where each leads below the profile.
const LOCAL_SETTINGS: &[(&str, &str)] = &[
    ("Application Data", r"AppData\Local"),
    ("Temporary Internet Files", r"AppData\Local\Microsoft\Windows\Temporary Internet Files"),
    ("History", r"AppData\Local\Microsoft\Windows\History"),
];

fn rests(profiles: &Profiles, input: &str) -> Vec<Vec<String>> {
    let mut v: Vec<Vec<String>> = locate(profiles, input).into_iter().map(|w| w.rest).collect();
    v.sort();
    v
}

#[test]
fn a_junction_below_local_settings_has_its_mirror_below_the_folder_local_settings_leads_to() {
    let m = machine();
    for (name, to) in LOCAL_SETTINGS {
        let target = to.to_lowercase().replace('\\', "/");
        for place in [format!(r"C:\Users\dev\Local Settings\{name}\x\y"), format!(r"C:\Users\dev\AppData\Local\{name}\x\y"), format!(r"C:\Documents and Settings\dev\Local Settings\{name}\x\y"), format!(r"C:\Users\dev\AppData\Local\{name}.\x\y")] {
            let all = rests(&m, &place);
            let want: Vec<String> = format!("{target}/x/y").split('/').map(str::to_owned).collect();
            assert!(all.contains(&want), "{place} leads to {target}: {all:?}");
        }
    }
    // The folder one below Local that is no junction leads nowhere else.
    let all = rests(&m, r"C:\Users\dev\AppData\Local\Other\x");
    assert_eq!(all.len(), 1, "{all:?}");
}
