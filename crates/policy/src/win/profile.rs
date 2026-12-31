//! Whose folder a name lies in: the accounts' profiles, the known folders
//! moved out of them, and the folders every account shares.
//!
//! Sources, from Microsoft Learn: `KNOWNFOLDERID`
//! (`windows/win32/shell/knownfolderid`) for each known folder's default place
//! and whether it is per account, "Known Folders" (`windows/win32/shell/known-folders`)
//! for their being movable, "Customize the default user profile by using
//! CopyProfile" (`windows-hardware/manufacture/desktop/`) for the default
//! profile as the template of each new account's, "Exclusions in Microsoft
//! Defender Antivirus" (`defender-endpoint/`) for the system account's profile
//! and "Application Compatibility: Junction Points and Backup Applications"
//! (`previous-versions/bb756982`) for the legacy folders that are links to
//! them. A link's name is read both ways: as a folder of that name and as what
//! it leads to.
//!
//! A profile is never taken to be `C:\Users\NAME`: the sensor reads each
//! account's profile folder and each moved known folder from the machine and
//! gives them here. A folder directly in the users folder that no account
//! owns is judged as a profile too, since the list may be stale.

use super::names;
use super::path::{Located, Name, Root};

/// A known folder an account may have moved, and where it is below the
/// profile when it has not been.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    Documents,
    Desktop,
    Downloads,
    Pictures,
    Music,
    Videos,
    RoamingAppData,
    LocalAppData,
    LocalAppDataLow,
    StartMenu,
    Programs,
    Startup,
}

impl Known {
    /// Below the profile, in lower case, by the folder's default place.
    pub fn below_profile(self) -> &'static [&'static str] {
        match self {
            Known::Documents => &["documents"],
            Known::Desktop => &["desktop"],
            Known::Downloads => &["downloads"],
            Known::Pictures => &["pictures"],
            Known::Music => &["music"],
            Known::Videos => &["videos"],
            Known::RoamingAppData => &["appdata", "roaming"],
            Known::LocalAppData => &["appdata", "local"],
            Known::LocalAppDataLow => &["appdata", "locallow"],
            Known::StartMenu => &["appdata", "roaming", "microsoft", "windows", "start menu"],
            Known::Programs => &["appdata", "roaming", "microsoft", "windows", "start menu", "programs"],
            Known::Startup => &["appdata", "roaming", "microsoft", "windows", "start menu", "programs", "startup"],
        }
    }
}

/// One account on the machine, as the sensor read it.
#[derive(Clone, Debug)]
pub struct Account {
    /// Its security identifier, `S-1-5-21-...`.
    pub sid: String,
    /// Its name, for what is said of it.
    pub name: String,
    /// Its profile folder, as the machine gives it: `C:\Users\dev`, or on
    /// another drive or a share.
    pub profile: String,
    /// The known folders it has moved, each to where.
    pub redirected: Vec<(Known, String)>,
}

/// What a name lies in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An account's profile, by its place in [`Profiles::accounts`].
    Account(usize),
    /// A folder in the users folder that no account in the list owns, by its
    /// name: judged as a profile.
    Unlisted(String),
    /// The default profile, copied for each account made after: judged as a
    /// profile, since what is put there is every new account's.
    Template,
    /// The system account's profile.
    SystemProfile,
    /// The folder every account shares, `C:\Users\Public`.
    Public,
    /// The folder of data every account shares, `C:\ProgramData`.
    ProgramData,
}

/// A name's place below a profile or a shared folder: what it lies in, and
/// the components below the folder, as if the folder stood at its default
/// place, so that a known folder moved away from the profile reads as below it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Where {
    pub kind: Kind,
    pub rest: Vec<String>,
}

impl Where {
    /// Whether the folder is judged as a profile, a home: an account's, one
    /// not in the list, the default profile and the system's.
    pub fn is_home(&self) -> bool {
        matches!(self.kind, Kind::Account(_) | Kind::Unlisted(_) | Kind::Template | Kind::SystemProfile)
    }
}

/// The legacy name of the users folder, which is a junction to it.
const LEGACY_USERS: &str = "documents and settings";

/// How many places one name is found in at most, through links.
const MAX_PLACES: usize = 64;

/// A legacy folder that is a junction, below a profile, and where it leads:
/// each spelling of a name below the profile that "Application Compatibility:
/// Junction Points and Backup Applications" lists (its `StartMenu` is also
/// written with the space the folder has). The junctions inside `Local
/// Settings`, which is itself a link to `AppData\Local`, are [`LOCAL_LINKS`].
const PROFILE_LINKS: &[(&[&str], &[&str])] = &[
    (&["my documents"], &["documents"]),
    (&["documents", "my music"], &["music"]),
    (&["documents", "my pictures"], &["pictures"]),
    (&["documents", "my videos"], &["videos"]),
    (&["local settings"], &["appdata", "local"]),
    (&["application data"], &["appdata", "roaming"]),
    (&["cookies"], &["appdata", "roaming", "microsoft", "windows", "cookies"]),
    (&["recent"], &["appdata", "roaming", "microsoft", "windows", "recent"]),
    (&["nethood"], &["appdata", "roaming", "microsoft", "windows", "network shortcuts"]),
    (&["printhood"], &["appdata", "roaming", "microsoft", "windows", "printer shortcuts"]),
    (&["sendto"], &["appdata", "roaming", "microsoft", "windows", "send to"]),
    (&["start menu"], &["appdata", "roaming", "microsoft", "windows", "start menu"]),
    (&["startmenu"], &["appdata", "roaming", "microsoft", "windows", "start menu"]),
    (&["templates"], &["appdata", "roaming", "microsoft", "windows", "templates"]),
];

/// The junctions the page lists inside `Local Settings`, which are the same
/// junctions inside `AppData\Local` that it is a link to (the page lists them
/// by their old place; that Windows makes them in the new one too is
/// unverified, and read both ways): each is a folder of that name and where it
/// leads, below the profile.
const LOCAL_LINKS: &[(&str, &[&str])] = &[
    ("application data", &["appdata", "local"]),
    ("temporary internet files", &["appdata", "local", "microsoft", "windows", "temporary internet files"]),
    ("history", &["appdata", "local", "microsoft", "windows", "history"]),
];

/// The same, below the program data folder: `Application Data` is the folder
/// itself, and the last three lead into the public profile (the flag).
const PROGRAM_DATA_LINKS: &[(&[&str], &[&str], bool)] = &[
    (&["application data"], &[], false),
    (&["start menu"], &["microsoft", "windows", "start menu"], false),
    (&["templates"], &["microsoft", "windows", "templates"], false),
    (&["desktop"], &["desktop"], true),
    (&["documents"], &["documents"], true),
    (&["favorites"], &["favorites"], true),
];

/// The public profile's own `My Music`, `My Pictures` and `My Videos`.
const PUBLIC_LINKS: &[(&[&str], &[&str])] = &[(&["documents", "my music"], &["music"]), (&["documents", "my pictures"], &["pictures"]), (&["documents", "my videos"], &["videos"])];

/// What one place below a profile or a shared folder is also, by a link.
fn through_links(w: &Where) -> Vec<Where> {
    let starts = |rest: &[String], from: &[&str]| rest.len() >= from.len() && rest.iter().zip(from).all(|(a, b)| a == b);
    let go = |rest: &[String], from: &[&str], to: &[&str], kind: Kind| {
        let mut v: Vec<String> = to.iter().map(|s| (*s).to_owned()).collect();
        v.extend(rest[from.len()..].iter().cloned());
        Where { kind, rest: v }
    };
    let mut out = Vec::new();
    match &w.kind {
        k if w.is_home() => {
            for (from, to) in PROFILE_LINKS {
                if starts(&w.rest, from) {
                    out.push(go(&w.rest, from, to, k.clone()));
                }
            }
            for (name, to) in LOCAL_LINKS {
                for folder in [&["appdata", "local"][..], &["local settings"][..]] {
                    let from: Vec<&str> = folder.iter().copied().chain([*name]).collect();
                    if starts(&w.rest, &from) {
                        out.push(go(&w.rest, &from, to, k.clone()));
                    }
                }
            }
        }
        Kind::ProgramData => {
            for (from, to, public) in PROGRAM_DATA_LINKS {
                if starts(&w.rest, from) {
                    out.push(go(&w.rest, from, to, if *public { Kind::Public } else { Kind::ProgramData }));
                }
            }
        }
        Kind::Public => {
            for (from, to) in PUBLIC_LINKS {
                if starts(&w.rest, from) {
                    out.push(go(&w.rest, from, to, Kind::Public));
                }
            }
        }
        _ => {}
    }
    out
}

struct Prefix {
    root: Root,
    parts: Vec<String>,
    kind: Kind,
    /// What a name under this prefix has below the profile before the rest.
    below: Vec<String>,
    /// Directly in the users folder, a folder that is not for the unlisted rule.
    direct: bool,
}

/// The machine's accounts and folders, as the sensor read them.
pub struct Profiles {
    accounts: Vec<Account>,
    prefixes: Vec<Prefix>,
    users: Option<(Root, Vec<String>)>,
    vocabulary: Vec<String>,
}

impl Default for Profiles {
    /// A machine with the standard places and no account named.
    fn default() -> Profiles {
        Profiles::new(r"C:\Users", r"C:\ProgramData", r"C:\Windows\System32\config\systemprofile", Vec::new())
    }
}

/// The root and components of a place the machine gave, if it gave one that
/// names a place.
fn place_of(text: &str) -> Option<(Root, Vec<String>)> {
    match super::path::parse(text) {
        super::path::Parsed::Located(Located { root, parts, .. }) => Some((root, parts.into_iter().map(|p| p.name).collect())),
        _ => None,
    }
}

impl Profiles {
    /// The folders of a machine: its users folder (`C:\Users`), its program
    /// data folder, the system account's profile, and each account. A place
    /// that does not name a folder is left out.
    pub fn new(users: &str, program_data: &str, system_profile: &str, accounts: Vec<Account>) -> Profiles {
        let mut prefixes = Vec::new();
        let mut add = |at: Option<(Root, Vec<String>)>, kind: Kind, below: &[&str], direct: bool| {
            if let Some((root, parts)) = at {
                prefixes.push(Prefix { root, parts, kind, below: below.iter().map(|s| (*s).to_owned()).collect(), direct });
            }
        };
        let users_at = place_of(users);
        // The folders directly in the users folder that are not accounts': the
        // other names of the shared folders are links ("All Users" for the
        // program data folder, "Default User" for the default profile), which
        // the pages opened do not show.
        if let Some((root, parts)) = &users_at {
            let below = |name: &str| Some((root.clone(), parts.iter().cloned().chain([name.to_owned()]).collect::<Vec<_>>()));
            add(below("public"), Kind::Public, &[], true);
            add(below("default"), Kind::Template, &[], true);
            add(below("default user"), Kind::Template, &[], true);
            add(below("all users"), Kind::ProgramData, &[], true);
        }
        add(place_of(program_data), Kind::ProgramData, &[], false);
        add(place_of(system_profile), Kind::SystemProfile, &[], false);
        for (i, account) in accounts.iter().enumerate() {
            let at = place_of(&account.profile);
            let direct = matches!((&at, &users_at), (Some((r, p)), Some((ur, up))) if r == ur && p.len() == up.len() + 1 && p[..up.len()] == up[..]);
            add(at, Kind::Account(i), &[], direct);
            for (known, to) in &account.redirected {
                add(place_of(to), Kind::Account(i), known.below_profile(), false);
            }
        }
        let mut vocabulary: Vec<String> = Vec::new();
        for p in &prefixes {
            vocabulary.extend(p.parts.iter().cloned());
            vocabulary.extend(p.below.iter().cloned());
        }
        vocabulary.extend(users_at.iter().flat_map(|(_, parts)| parts.iter().cloned()));
        vocabulary.sort_unstable();
        vocabulary.dedup();
        Profiles { accounts, prefixes, users: users_at, vocabulary }
    }

    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    /// The names the machine's folders are made of, which an 8.3 alias of one
    /// is expanded against.
    pub fn vocabulary(&self) -> &[String] {
        &self.vocabulary
    }

    /// Where `located` lies below a profile or shared folder, in every way it
    /// could be read: an alias of a folder's name expanded to the names the
    /// machine gave, and a moved known folder read below the profile too. Empty
    /// where it lies in none, and None where the name has more readings than are
    /// made ([`super::path::Readings::cut`]): the places it lies in are not all
    /// known, and no answer is given.
    pub fn locate(&self, located: &Located) -> Option<Vec<Where>> {
        let extra: Vec<&str> = self.vocabulary.iter().map(String::as_str).collect();
        let mut out: Vec<Where> = Vec::new();
        for l in located.each() {
            let readings = l.readings(&extra);
            if readings.cut() {
                return None;
            }
            for reading in readings {
                for found in self.locate_name(&reading) {
                    if !out.contains(&found) {
                        out.push(found);
                    }
                }
            }
        }
        Some(out)
    }

    /// Where one reading of a name lies, and where it is by each link it
    /// passes through, as `Documents and Settings` is `Users`.
    pub fn locate_name(&self, reading: &Name) -> Vec<Where> {
        let mut out = self.locate_in(reading);
        // `Documents and Settings`, beside the users folder, is a link to it.
        if let Some((root, parts)) = &self.users
            && let Some((users, parent)) = parts.split_last()
            && reading.root.could_be(root)
            && reading.parts.len() >= parts.len()
            && reading.parts[..parent.len()] == *parent
            && reading.parts[parent.len()] == LEGACY_USERS
        {
            let mut via = reading.clone();
            via.parts[parent.len()] = users.clone();
            for found in self.locate_in(&via) {
                if !out.contains(&found) {
                    out.push(found);
                }
            }
        }
        let mut i = 0;
        while i < out.len() && out.len() < MAX_PLACES {
            for found in through_links(&out[i]) {
                if !out.contains(&found) {
                    out.push(found);
                }
            }
            i += 1;
        }
        out
    }

    fn locate_in(&self, reading: &Name) -> Vec<Where> {
        let mut out: Vec<Where> = Vec::new();
        let mut direct = false;
        for p in &self.prefixes {
            if !reading.root.could_be(&p.root) || reading.parts.len() < p.parts.len() || reading.parts[..p.parts.len()] != p.parts[..] {
                continue;
            }
            direct |= p.direct;
            let mut rest = p.below.clone();
            rest.extend(reading.parts[p.parts.len()..].iter().cloned());
            let found = Where { kind: p.kind.clone(), rest };
            if !out.contains(&found) {
                out.push(found);
            }
        }
        if let Some((root, parts)) = &self.users {
            let n = parts.len();
            if !direct && reading.root.could_be(root) && reading.parts.len() > n && reading.parts[..n] == parts[..] {
                out.push(Where { kind: Kind::Unlisted(reading.parts[n].clone()), rest: reading.parts[n + 1..].to_vec() });
            }
        }
        out
    }

    /// Whether `place` is the profile of the account with security identifier
    /// `sid`: Some for an account's own, None for a folder no account owns.
    pub fn is_own(&self, place: &Where, sid: &str) -> Option<bool> {
        let Kind::Account(i) = place.kind else { return None };
        Some(names::fold(&self.accounts[i].sid) == names::fold(sid))
    }

    /// The account whose profile `place` lies in.
    pub fn account(&self, place: &Where) -> Option<&Account> {
        match place.kind {
            Kind::Account(i) => self.accounts.get(i),
            _ => None,
        }
    }
}
