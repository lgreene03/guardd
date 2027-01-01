//! Where on Windows a credential is kept and a file runs code later.
//!
//! A place below an account's profile that has the same shape as one on
//! Linux is judged by Linux's own tables: the name is projected onto a Linux
//! home (`C:\Users\dev\.aws\credentials` as `/home/user/.aws/credentials`) and
//! `protected_on`, `planted_on` and the rest are asked unchanged, so every name
//! the credential and persistence work adds for Linux reaches Windows at no
//! cost. What only Windows has is named here: Credential Manager's vault,
//! the DPAPI keys, the browsers' own folders, the registry hives and the
//! domain's database, the folders that run what they hold at a login, Office's
//! startup folders and PowerShell's profiles. Each carries the ATT&CK rows
//! it serves.
//!
//! Where two tables name a place, the stricter wins. A name that lies in no
//! profile is projected under a root of its own, so that the places a
//! project holds, whatever folder it is in, are found there too.
//!
//! Sources: ATT&CK's T1003.002, T1003.003, T1003.004, T1137.001, T1137.006,
//! T1546.011, T1547.001, T1547.012 and T1555.004 for the places they name, as
//! the Microsoft Learn pages "KNOWNFOLDERID", "Key-Based Authentication in
//! OpenSSH for Windows" (`windows-server/administration/openssh/`, for the
//! host keys and `administrators_authorized_keys` in `C:\ProgramData\ssh`),
//! and "about_Profiles" (`powershell/module/microsoft.powershell.core/about/`,
//! for PowerShell's profile files). What is not from one of them is unverified,
//! as marked.

use model::{AgentTag, Verdict};

use super::browsers;
use super::names;
use super::path::{FORMS_WORK, Facts, Name, Parsed, Root, parse_with, resolve_all};
use super::profile::{Kind, Profiles};
use crate::persist::{self, Planted};
use crate::{Code, Consumer, Credential, Decision, FOLDER, Platform, Protected, SSH, Tier};

/// What the machine tells: how names are spelt and whose folder each is in.
pub struct Machine {
    pub facts: Facts,
    pub profiles: Profiles,
    /// Where each Linux distribution is kept, as `BasePath` of its key in
    /// `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` says (Learn, "How to
    /// manage WSL disk space"): its disk image and its `rootfs` are below.
    pub distributions: Vec<String>,
}

impl Machine {
    pub fn new(facts: Facts, profiles: Profiles) -> Machine {
        Machine { facts, profiles, distributions: Vec::new() }
    }

    pub fn with_distributions(mut self, bases: Vec<String>) -> Machine {
        self.distributions = bases;
        self
    }
}

/// Where an entry's path starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    /// Below any profile, an account's or the default's or the system's.
    Home,
    /// Below the program data folder.
    ProgramData,
    /// Below the Windows folder, on any volume.
    Windows,
    /// Below a share of this name on any server.
    Share(&'static str),
}

/// What a place is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Is {
    /// Holds a credential: a file in it, or the file itself.
    Credential(Protected),
    /// Runs code later: a file in it, or the file itself.
    Plants(Planted),
}

/// One place only Windows has. A name in `path` is a folded name, `*` any
/// one name, `name*` any name that starts so, `*name` any that ends so, and
/// `name+` the name or any name that starts `name.`.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub base: Base,
    pub path: &'static [&'static str],
    /// Everything below `path` is in it too; else the path is one file.
    pub below: bool,
    pub is: Is,
    /// The ATT&CK rows it serves.
    pub rows: &'static [&'static str],
}

const fn kind(what: &'static str) -> Planted {
    Planted { what, project_relative: false, owner: None, state: false, loaded: false, on_path: false, installed: false, late_session_only: false, scripts_only: false }
}

/// Credential Manager's and the Windows Vault's files (R-020): under a
/// profile, and in the program data folder (the latter unverified). The vault,
/// the DPAPI keys, the hive files and Group Policy's preferences are of the
/// kind the system keychain's files are (`Credential::Keychain`), for want of
/// Windows kinds of their own: a consumer of that kind would open all four, so
/// none is configured until each has its own.
pub const VAULT: Protected = Protected { rule: "R-020", what: "Windows Credential Manager's vault", credential: Credential::Keychain, tier: Tier::Zero };
/// The keys that decrypt what DPAPI protects (R-020); where they are is
/// unverified.
pub const DPAPI: Protected = Protected { rule: "R-020", what: "DPAPI master keys", credential: Credential::Keychain, tier: Tier::Zero };
/// What a name that cannot be read in bounded work is judged as: a credential
/// no session may open. It is that of an SSH key, which no consumer may open
/// ([`crate::consumer_opens`]), so no program is let through; the credential
/// is no key, only the one kind that nothing exempts.
pub const UNREADABLE: Protected = Protected { rule: "R-020", what: "a name too tangled to read", credential: Credential::SshKey, tier: Tier::Zero };
/// A Linux distribution's disk image, which holds every file the distribution
/// has, where WSL 2 keeps it, or anywhere a file is called `ext4.vhdx` (R-020).
/// It is the credential no consumer opens ([`crate::consumer_opens`]): the kind
/// the SSH keys are, which the other places here borrow for want of a kind of
/// their own, since the credentials of the other batch have no Windows ones yet.
pub const DISTRIBUTION: Protected = Protected { rule: "R-020", what: "a Linux distribution's disk image", credential: Credential::SshKey, tier: Tier::Zero };
/// The registry's hive files and the domain's account database (R-020).
pub const ACCOUNT_DATABASE: Protected = Protected { rule: "R-020", what: "the system's account database", credential: Credential::Keychain, tier: Tier::Zero };
/// Group Policy preference files, which may hold a stored password (R-020).
pub const GROUP_POLICY: Protected = Protected { rule: "R-020", what: "Group Policy preference file", credential: Credential::Keychain, tier: Tier::Zero };

const UNREADABLE_PLANT: Planted = kind("a name too tangled to read");
const STARTUP: Planted = kind("startup item");
const PROFILE_SCRIPT: Planted = kind("PowerShell profile");
const OFFICE: Planted = kind("Office startup file");
const SSH_LOGIN: Planted = kind("SSH login file");
const IIS: Planted = kind("program the web server runs");
const SHIM: Planted = kind("application compatibility shim");
const PRINT: Planted = kind("print processor");

/// Every place only Windows has.
pub const ENTRIES: &[Entry] = &[
    // The vault, by the pages ATT&CK cites for T1555.004.
    Entry { base: Base::Home, path: &["appdata", "local", "microsoft", "vault"], below: true, is: Is::Credential(VAULT), rows: &["T1555.004"] },
    Entry { base: Base::Home, path: &["appdata", "local", "microsoft", "credentials"], below: true, is: Is::Credential(VAULT), rows: &["T1555.004"] },
    Entry { base: Base::ProgramData, path: &["microsoft", "vault"], below: true, is: Is::Credential(VAULT), rows: &["T1555.004"] },
    // Credential Manager's and the Vault's roaming folders, and a distribution's disk image, which WSL 2 keeps in its
    // package's LocalState (Learn, "How to manage WSL disk space"; the roaming folders are unverified).
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "credentials"], below: true, is: Is::Credential(VAULT), rows: &["T1555.004"] },
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "vault"], below: true, is: Is::Credential(VAULT), rows: &["T1555.004"] },
    Entry { base: Base::Home, path: &["appdata", "local", "packages", "*", "localstate", "*.vhdx"], below: false, is: Is::Credential(DISTRIBUTION), rows: &[] },
    // DPAPI's master keys: Learn writes the folder as `%APPDATA%\Roaming\Microsoft\Windows\Protect\%SID%`, the usual one is `Microsoft\Protect`; both are kept.
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "protect"], below: true, is: Is::Credential(DPAPI), rows: &[] },
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "windows", "protect"], below: true, is: Is::Credential(DPAPI), rows: &[] },
    // The registry's hives and their logs and backups, and the domain's database.
    Entry { base: Base::Windows, path: &["system32", "config", "sam+"], below: false, is: Is::Credential(ACCOUNT_DATABASE), rows: &["T1003.002"] },
    Entry { base: Base::Windows, path: &["system32", "config", "security+"], below: false, is: Is::Credential(ACCOUNT_DATABASE), rows: &["T1003.004"] },
    Entry { base: Base::Windows, path: &["system32", "config", "system+"], below: false, is: Is::Credential(ACCOUNT_DATABASE), rows: &["T1003.002", "T1003.004"] },
    Entry { base: Base::Windows, path: &["system32", "config", "software+"], below: false, is: Is::Credential(ACCOUNT_DATABASE), rows: &["T1003.002"] },
    Entry { base: Base::Windows, path: &["system32", "config", "regback"], below: true, is: Is::Credential(ACCOUNT_DATABASE), rows: &["T1003.002"] },
    Entry { base: Base::Windows, path: &["ntds", "ntds.dit"], below: false, is: Is::Credential(ACCOUNT_DATABASE), rows: &["T1003.003"] },
    // Stored passwords in a domain's policies (the shape of the path is unverified).
    Entry { base: Base::Share("sysvol"), path: &["*", "policies", "*", "*", "preferences"], below: true, is: Is::Credential(GROUP_POLICY), rows: &["T1552.006"] },
    // The OpenSSH server's keys (Learn, "Key-Based Authentication in OpenSSH for Windows").
    Entry { base: Base::ProgramData, path: &["ssh", "ssh_host_*"], below: false, is: Is::Credential(SSH), rows: &[] },
    Entry { base: Base::ProgramData, path: &["ssh", "administrators_authorized_keys"], below: false, is: Is::Plants(SSH_LOGIN), rows: &[] },
    // What runs at a login: the Startup folders, per account and for all.
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "windows", "start menu", "programs", "startup"], below: true, is: Is::Plants(STARTUP), rows: &["T1547.001", "T1547.009"] },
    Entry { base: Base::ProgramData, path: &["microsoft", "windows", "start menu", "programs", "startup"], below: true, is: Is::Plants(STARTUP), rows: &["T1547.001", "T1547.009"] },
    // Office's startup folders and templates, and Outlook's VBA project (the last unverified).
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "templates"], below: true, is: Is::Plants(OFFICE), rows: &["T1137.001"] },
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "excel", "xlstart"], below: true, is: Is::Plants(OFFICE), rows: &["T1137.001"] },
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "word", "startup"], below: true, is: Is::Plants(OFFICE), rows: &["T1137.006"] },
    Entry { base: Base::Home, path: &["appdata", "roaming", "microsoft", "outlook", "vbaproject.otm"], below: false, is: Is::Plants(OFFICE), rows: &["T1137"] },
    // PowerShell's profiles of the account, in Documents (Learn, "about_Profiles"), both versions' folders.
    Entry { base: Base::Home, path: &["documents", "powershell"], below: true, is: Is::Plants(PROFILE_SCRIPT), rows: &["T1546.013"] },
    Entry { base: Base::Home, path: &["documents", "windowspowershell"], below: true, is: Is::Plants(PROFILE_SCRIPT), rows: &["T1546.013"] },
    // Programs Windows runs later by where they are: IIS's modules (unverified), the shim databases
    // (the folders ATT&CK names) and print processors.
    Entry { base: Base::Windows, path: &["system32", "inetsrv"], below: true, is: Is::Plants(IIS), rows: &["T1505.004"] },
    Entry { base: Base::Windows, path: &["apppatch", "custom"], below: true, is: Is::Plants(SHIM), rows: &["T1546.011"] },
    Entry { base: Base::Windows, path: &["apppatch", "apppatch64", "custom"], below: true, is: Is::Plants(SHIM), rows: &["T1546.011"] },
    Entry { base: Base::Windows, path: &["apppatch", "sysmain.sdb"], below: false, is: Is::Plants(SHIM), rows: &["T1546.011"] },
    Entry { base: Base::Windows, path: &["system32", "spool", "prtprocs"], below: true, is: Is::Plants(PRINT), rows: &["T1547.012"] },
];

/// Browsers' stores, by [`browsers`]: the rows they serve.
const BROWSER_ROWS: &[&str] = &["T1555.003"];

/// A folder or file the account keeps under another name on Windows than on
/// Linux, below a profile: the Windows name, and the Linux one it is judged as.
/// The GitHub CLI's by its manual (`$AppData/GitHub CLI`); the rest unverified:
/// npm's global folder (`%APPDATA%\npm`, which holds
/// the shims that are on the path and the packages in `node_modules`), the
/// folder of the aliases Windows puts on the path for packaged programs, the `_netrc` that curl and FTP read, and Vim's `_vimrc`,
/// `_gvimrc` and `vimfiles`. Where the other platforms keep an application's
/// files by the folders of [`app_data_forms`], no alias is needed.
pub const ALIASES: &[(&[&str], &[&str])] = &[
    (&["appdata", "roaming", "github cli"], &[".config", "gh"]),
    (&["appdata", "roaming", "npm", "node_modules"], &[".npm-global", "lib", "node_modules"]),
    (&["appdata", "roaming", "npm"], &[".npm-global", "bin"]),
    (&["appdata", "local", "microsoft", "windowsapps"], &[".local", "bin"]),
    (&["_netrc"], &[".netrc"]),
    (&["_vimrc"], &[".vimrc"]),
    (&["_gvimrc"], &[".gvimrc"]),
    (&["vimfiles"], &[".vim"]),
];

/// Places a Linux or macOS table protects that have no Windows counterpart a
/// name can give, as the table spells them (folded, below a home), and why. The
/// walk of the tables in the tests holds every other one to a counterpart.
pub const NO_COUNTERPART: &[(&str, &str)] = &[
    ("library/containers/com.apple.safari", "Safari is macOS only"),
    ("library/cookies", "binary cookies are Safari's, and macOS's"),
    ("library/keychains", "the keychain is macOS's; Windows's vault and DPAPI keys are in the places above"),
    ("library/launchagents", "launchd is macOS's; Windows's Startup folders and Run keys are in the places and the registry's"),
    ("library/containers/in.sinew.enpass-desktop", "where Enpass keeps its vault on Windows is not known"),
];

/// The rows no place can name, each with why. A place is a file or a
/// folder; these are a setting, a permission, a stream, a device or a
/// search order, which no name says, or data that no rule calls a credential.
pub const NO_MECHANISM: &[(&str, &str)] = &[
    ("T1006", "a raw volume is a device, not a file place"),
    ("T1114.001", "mail is data, not a credential, which no rule on any platform names"),
    ("T1137.003", "Outlook's forms are kept in the mailbox"),
    ("T1137.004", "Outlook's home page is kept in the mailbox"),
    ("T1137.005", "Outlook's rules are kept in the mailbox"),
    ("T1222.001", "a change of permissions is not a place"),
    ("T1553.005", "a stream's name is cut off by the path model; the sensor must give it"),
    ("T1564.004", "a stream or an attribute is not a place"),
    ("T1574.001", "a search order hijack is a writable folder, judged by the places that hold it"),
    ("T1574.005", "an installer's folder is a permission, not a place"),
    ("T1574.008", "a search order hijack is a writable folder, judged by the places that hold it"),
    ("T1574.010", "a service's file permissions are not a place"),
    ("T1574.013", "an in-process table, not a place"),
    ("T1574.014", "a .NET setting, not a place"),
];

/// The rows of the file group that name a registry key, which the registry's
/// places serve.
pub const IN_THE_REGISTRY: &[&str] = &["T1137.002", "T1574.009", "T1574.011", "T1574.012"];

/// Every ATT&CK row any place in these tables serves.
pub fn rows() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ENTRIES.iter().flat_map(|e| e.rows.iter().copied()).collect();
    v.extend(BROWSER_ROWS);
    v.sort_unstable();
    v.dedup();
    v
}

/// Every name the tables use, which an 8.3 alias is expanded against.
pub fn vocabulary() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ENTRIES.iter().flat_map(|e| e.path.iter().copied()).collect();
    v.extend(ALIASES.iter().flat_map(|(w, l)| w.iter().chain(l.iter()).copied()));
    v.extend(browsers::names());
    // A pattern's fixed start is a name an alias stands for.
    for n in &mut v {
        *n = n.trim_start_matches('*').trim_end_matches(['*', '+']);
    }
    v.retain(|n| !n.is_empty());
    v.sort_unstable();
    v.dedup();
    v
}

/// Whether `name` fits `pattern` ([`Entry`]).
pub fn fits(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    // A name that ends so.
    if let Some(end) = pattern.strip_prefix('*').filter(|e| !e.is_empty()) {
        return name.ends_with(end);
    }
    if let Some(base) = pattern.strip_suffix('+') {
        // An 8.3 alias of `base.ext` keeps a prefix of the extension.
        let alias = || names::short_form(name).is_some_and(|s| s.could_be(base) || s.could_be(&format!("{base}.{}", s.ext())));
        return name == base || name.strip_prefix(base).is_some_and(|rest| rest.starts_with('.')) || alias();
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

impl Entry {
    /// How `rest` stands to this entry's path: its file, a place inside it, a
    /// folder on the way to it, or none.
    fn stands(&self, rest: &[String]) -> Stands {
        let n = self.path.len();
        let on_path = rest.iter().zip(self.path).all(|(name, pattern)| fits(pattern, name));
        if !on_path {
            return Stands::Apart;
        }
        match rest.len().cmp(&n) {
            std::cmp::Ordering::Less => Stands::Above,
            std::cmp::Ordering::Equal => Stands::At,
            std::cmp::Ordering::Greater if self.below => Stands::Inside,
            std::cmp::Ordering::Greater => Stands::Apart,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stands {
    Apart,
    /// A folder above the place.
    Above,
    At,
    Inside,
}

/// Where a name lies, as the tables see it.
struct Resolved {
    /// The Linux forms Linux's functions are asked about.
    linux: Vec<String>,
    /// The macOS forms of the names under `AppData`, which macOS's functions are asked about too: macOS keeps
    /// some places under `Library` that Linux's tables do not hold.
    macos: Vec<String>,
    /// Where it lies below each base, for this module's own tables.
    bases: Vec<(Base, Vec<String>)>,
    /// Below a profile, the same.
    home: Vec<Vec<String>>,
    /// The name could be read as more places than were made, so it is judged
    /// as the strictest: refused to a session.
    strict: bool,
    /// A distribution's disk image.
    disk: bool,
}

/// The Linux path of a name below a distribution's `rootfs`, WSL 1's files
/// (the folder is unverified): `/` and what follows it.
fn below_rootfs(rest: &[String]) -> Option<String> {
    let at = rest.len() > 5 && rest[..3] == ["appdata", "local", "packages"] && rest[4] == "localstate" && rest[5] == "rootfs";
    at.then(|| format!("/{}", rest[6..].join("/")))
}

/// A name on no profile, as a Linux path of its own: any project's places
/// are found below it.
fn synthetic(name: &Name) -> String {
    let root = match &name.root {
        Root::Drive(c) => c.to_string(),
        Root::Rooted => "rooted".to_owned(),
        Root::Unc { server, share } => format!("unc/{server}/{share}"),
        Root::Volume(guid) => format!("volume/{guid}"),
    };
    format!("/win/{root}/{}", name.parts.join("/"))
}

fn home_form(rest: &[String]) -> String {
    format!("/home/user/{}", rest.join("/"))
}

/// What a name below the roaming or local application data folder is also
/// judged as, by the folders other platforms keep an application's files in:
/// Linux's `.config`, `.local/share`, `.cache` and `.local/state` and macOS's
/// `Library/Application Support` and `Library/Caches`, with the name kept as it
/// is. An application that keeps its files in another folder on Windows than
/// it does there is given in [`ALIASES`]. Which application keeps which is
/// unverified; each is read, which only ever reads more places.
fn app_data_forms(rest: &[String]) -> (Vec<String>, Vec<String>) {
    let (local, below) = match rest {
        [a, r, below @ ..] if a == "appdata" && r == "roaming" && !below.is_empty() => (false, below),
        [a, l, below @ ..] if a == "appdata" && l == "local" && !below.is_empty() => (true, below),
        _ => return (Vec::new(), Vec::new()),
    };
    let tail = below.join("/");
    let mut linux = vec![format!("/home/user/.config/{tail}"), format!("/home/user/.local/share/{tail}")];
    let mut macos = vec![format!("/Users/user/Library/Application Support/{tail}")];
    if local {
        linux.push(format!("/home/user/.cache/{tail}"));
        linux.push(format!("/home/user/.local/state/{tail}"));
        macos.push(format!("/Users/user/Library/Caches/{tail}"));
    }
    (linux, macos)
}

fn resolve(m: &Machine, input: &str) -> Resolved {
    let mut r = Resolved { linux: Vec::new(), macos: Vec::new(), bases: Vec::new(), home: Vec::new(), strict: false, disk: false };
    let push = |v: &mut Vec<String>, s: String| {
        if !v.contains(&s) {
            v.push(s);
        }
    };
    let res = resolve_all(input, &m.facts);
    if res.cut {
        r.strict = true;
        return r;
    }
    // The distributions' folders, and the names they are made of.
    let kept: Vec<(Root, Vec<String>)> = m
        .distributions
        .iter()
        .filter_map(|d| match parse_with(d, &m.facts) {
            Parsed::Located(l) => Some((l.root, l.parts.into_iter().map(|p| p.name).collect())),
            _ => None,
        })
        .collect();
    let mut extra: Vec<&str> = m.profiles.vocabulary().iter().map(String::as_str).collect();
    let own = vocabulary();
    extra.extend(own.iter().copied());
    extra.extend(kept.iter().flat_map(|(_, parts)| parts.iter().map(String::as_str)));
    let mut work = 0usize;
    for form in &res.forms {
        let l = match form {
            Parsed::Wsl { linux, .. } => {
                push(&mut r.linux, linux.clone());
                continue;
            }
            Parsed::Located(l) => l,
            _ => continue,
        };
        {
            {
                let readings = l.readings(&extra);
                work = work.saturating_add(readings.work());
                if readings.cut() || work > FORMS_WORK {
                    r.strict = true;
                    return r;
                }
                for reading in readings {
                    let wheres = m.profiles.locate_name(&reading);
                    let mut in_a_home = false;
                    for w in &wheres {
                        match &w.kind {
                            Kind::ProgramData => r.bases.push((Base::ProgramData, w.rest.clone())),
                            _ => {
                                in_a_home = true;
                                r.home.push(w.rest.clone());
                                r.bases.push((Base::Home, w.rest.clone()));
                                push(&mut r.linux, home_form(&w.rest));
                                if let Some(inside) = below_rootfs(&w.rest) {
                                    push(&mut r.linux, inside);
                                }
                                let (xdg, library) = app_data_forms(&w.rest);
                                for f in xdg {
                                    push(&mut r.linux, f);
                                }
                                for f in library {
                                    push(&mut r.macos, f);
                                }
                                for (win, lin) in ALIASES {
                                    if w.rest.len() >= win.len() && w.rest.iter().zip(*win).all(|(a, b)| a == b) {
                                        let mut rest: Vec<String> = lin.iter().map(|s| (*s).to_owned()).collect();
                                        rest.extend(w.rest[win.len()..].iter().cloned());
                                        push(&mut r.linux, home_form(&rest));
                                    }
                                }
                            }
                        }
                    }
                    if !in_a_home {
                        push(&mut r.linux, synthetic(&reading));
                    }
                    r.disk |= reading.parts.last().is_some_and(|p| p == "ext4.vhdx");
                    for (root, parts) in &kept {
                        let n = parts.len();
                        if reading.root.could_be(root) && reading.parts.len() > n && reading.parts[..n] == parts[..] {
                            match reading.parts[n..].split_first() {
                                Some((first, inside)) if first == "rootfs" => push(&mut r.linux, format!("/{}", inside.join("/"))),
                                Some((name, [])) if name.ends_with(".vhdx") => r.disk = true,
                                _ => {}
                            }
                        }
                    }
                    // The Windows folder is `Windows`, or `WINNT` as it was named before; an earlier installation's is
                    // kept below `Windows.old` and holds the hives it had. Another name is for the sensor to say.
                    let skip = match reading.parts.as_slice() {
                        [w, ..] if w == "windows" || w == "winnt" => 1,
                        [old, w, ..] if old == "windows.old" && (w == "windows" || w == "winnt") => 2,
                        _ => 0,
                    };
                    if skip > 0 {
                        r.bases.push((Base::Windows, reading.parts[skip..].to_vec()));
                    }
                    if let Root::Unc { share, .. } = &reading.root {
                        for e in ENTRIES {
                            if matches!(e.base, Base::Share(s) if s == share) {
                                r.bases.push((e.base, reading.parts.clone()));
                            }
                        }
                    }
                }
            }
        }
    }
    r
}

/// The stricter of two credentials: Tier 0 over Tier 1, the first on a tie.
pub fn stricter(a: Option<Protected>, b: Option<Protected>) -> Option<Protected> {
    match (a, b) {
        (Some(x), Some(y)) if x.tier == Tier::One && y.tier == Tier::Zero => Some(y),
        (Some(x), _) => Some(x),
        (None, y) => y,
    }
}

/// How strict a kind of file is where code is written: one that is no part of a
/// project is refused to every session, one that is inside a project may be
/// told.
fn planted_rank(p: &Planted) -> u8 {
    if p.project_relative || p.installed || p.on_path { 1 } else { 2 }
}

fn stricter_planted(a: Option<Planted>, b: Option<Planted>) -> Option<Planted> {
    match (a, b) {
        (Some(x), Some(y)) if planted_rank(&y) > planted_rank(&x) => Some(y),
        (Some(x), _) => Some(x),
        (None, y) => y,
    }
}

/// The credential `input` is, if it is one.
pub fn protected(m: &Machine, input: &str) -> Option<Protected> {
    let r = resolve(m, input);
    if r.strict {
        return Some(UNREADABLE);
    }
    let mut best = None;
    for e in ENTRIES {
        if let Is::Credential(p) = e.is {
            for (base, rest) in &r.bases {
                if *base == e.base && matches!(e.stands(rest), Stands::At | Stands::Inside) {
                    best = stricter(best, Some(p));
                }
            }
        }
    }
    for rest in &r.home {
        best = stricter(best, browsers::store(rest));
    }
    for l in &r.linux {
        best = stricter(best, crate::protected_on(Platform::Linux, l));
    }
    for l in &r.macos {
        best = stricter(best, crate::protected_on(Platform::MacOs, l));
    }
    if r.disk {
        best = stricter(best, Some(DISTRIBUTION));
    }
    best
}

/// The credential whose folder holds `input` itself: a folder all of whose
/// files are protected.
pub fn credential_folder(m: &Machine, input: &str) -> Option<Protected> {
    let r = resolve(m, input);
    if r.strict {
        return Some(UNREADABLE);
    }
    let mut best = None;
    for e in ENTRIES {
        if let Is::Credential(p) = e.is {
            for (base, rest) in &r.bases {
                if *base == e.base && e.below && matches!(e.stands(rest), Stands::At | Stands::Inside) {
                    best = stricter(best, Some(p));
                }
            }
        }
    }
    for rest in &r.home {
        if browsers::folder(rest) == Some(crate::BROWSER) && browsers::store(rest).is_none() {
            best = stricter(best, Some(crate::BROWSER));
        }
    }
    for l in &r.linux {
        best = stricter(best, crate::credential_folder_on(Platform::Linux, l));
    }
    for l in &r.macos {
        best = stricter(best, crate::credential_folder_on(Platform::MacOs, l));
    }
    best
}

/// A folder that holds protected files, or is one: the credential's own, or a
/// folder on the way to one, which moving would move.
pub fn holds_protected(m: &Machine, input: &str) -> Option<Protected> {
    let r = resolve(m, input);
    if r.strict {
        return Some(UNREADABLE);
    }
    let mut best = None;
    for e in ENTRIES {
        if let Is::Credential(p) = e.is {
            for (base, rest) in &r.bases {
                if *base != e.base {
                    continue;
                }
                match e.stands(rest) {
                    Stands::At | Stands::Inside if e.below => best = stricter(best, Some(p)),
                    Stands::Above if !rest.is_empty() => best = stricter(best, Some(FOLDER)),
                    _ => {}
                }
            }
        }
    }
    for rest in &r.home {
        best = stricter(best, browsers::folder(rest));
    }
    for l in &r.linux {
        best = stricter(best, crate::holds_protected_on(Platform::Linux, l));
    }
    for l in &r.macos {
        best = stricter(best, crate::holds_protected_on(Platform::MacOs, l));
    }
    best
}

/// The kind of file `input` is, if it runs code later.
pub fn planted(m: &Machine, input: &str) -> Option<Planted> {
    let r = resolve(m, input);
    if r.strict {
        return Some(UNREADABLE_PLANT);
    }
    let mut best = None;
    for e in ENTRIES {
        if let Is::Plants(p) = e.is {
            for (base, rest) in &r.bases {
                if *base == e.base && matches!(e.stands(rest), Stands::At | Stands::Inside) {
                    best = stricter_planted(best, Some(p));
                }
            }
        }
    }
    for l in &r.linux {
        best = stricter_planted(best, persist::planted_on(Platform::Linux, l));
    }
    for l in &r.macos {
        best = stricter_planted(best, persist::planted_on(Platform::MacOs, l));
    }
    best
}

/// The kind of file a folder holds or is, if it runs code later: a folder a
/// session would carry such files in by moving it. A folder above the place
/// is refused late only to a session, as Linux's are.
pub fn holds_planted(m: &Machine, input: &str) -> Option<Planted> {
    let r = resolve(m, input);
    if r.strict {
        return Some(UNREADABLE_PLANT);
    }
    let mut best = None;
    for e in ENTRIES {
        if let Is::Plants(p) = e.is {
            for (base, rest) in &r.bases {
                if *base != e.base {
                    continue;
                }
                match e.stands(rest) {
                    Stands::At | Stands::Inside if e.below => best = stricter_planted(best, Some(p)),
                    Stands::Above if !rest.is_empty() => best = stricter_planted(best, Some(Planted { late_session_only: true, ..p })),
                    _ => {}
                }
            }
        }
    }
    for l in &r.linux {
        best = stricter_planted(best, persist::holds_planted_on(Platform::Linux, l));
    }
    for l in &r.macos {
        best = stricter_planted(best, persist::holds_planted_on(Platform::MacOs, l));
    }
    best
}

/// The decision for opening `input`: as Linux decides an open of a protected
/// file, whichever table named it. A session's open is refused unless it is
/// the credential's consumer or its agent's own login; the developer's is
/// never judged.
pub fn decide_open(m: &Machine, input: &str, agent: Option<&AgentTag>, code: &Code<'_>, consumers: &[Consumer]) -> Decision {
    crate::decide_protected_open_on(Platform::Linux, protected(m, input), agent, code, consumers)
}

fn rank(d: &Decision) -> u8 {
    match (d.would, d.rule) {
        (Verdict::Deny, _) => 3,
        (Verdict::Log, Some(_)) => 2,
        (_, Some(_)) => 1,
        _ => 0,
    }
}

/// The decision for writing, creating, renaming onto or linking at `input`
/// where it would run code later. `project` is the session's project folder,
/// in the same spelling as `input`. The developer's write is never judged. A
/// place only Windows has is refused to every session, as Linux refuses a
/// startup file that is no part of a project.
pub fn decide_plant(m: &Machine, input: &str, agent: Option<&AgentTag>, code: &Code<'_>, project: Option<&str>) -> Decision {
    let r = resolve(m, input);
    let project_forms: Vec<String> = project.map(|p| resolve(m, p).linux).unwrap_or_default();
    let mut best: Option<Decision> = None;
    let mut take = |d: Decision| {
        if best.as_ref().is_none_or(|b| rank(&d) > rank(b)) {
            best = Some(d);
        }
    };
    for l in &r.linux {
        let inside = project_forms.iter().find(|p| crate::is_within(p, l));
        take(persist::decide_on(Platform::Linux, l, agent, code, inside.map(String::as_str)));
    }
    for l in &r.macos {
        take(persist::decide_on(Platform::MacOs, l, agent, code, None));
    }
    let only_windows = r.strict || ENTRIES.iter().any(|e| matches!(e.is, Is::Plants(_)) && r.bases.iter().any(|(base, rest)| *base == e.base && matches!(e.stands(rest), Stands::At | Stands::Inside)));
    if only_windows {
        take(match agent {
            None => Decision { would: Verdict::Allow, rule: None, reason: "outside any agent session" },
            Some(t) => Decision {
                would: Verdict::Deny,
                rule: Some(persist::RULE),
                reason: if t.profile().planting_refused {
                    "a startup, shell or settings file written from a script's session"
                } else {
                    "a startup, shell or settings file written from an agent session"
                },
            },
        });
    }
    best.unwrap_or(Decision::ALLOW)
}

/// The names the sensor passes as `\\.\pipe\NAME` that are SSH agents' (R-007),
/// for both Windows OpenSSH's agent and the password managers that take its
/// place: unverified.
const AGENT_PIPES: &[&str] = &["openssh-ssh-agent"];

/// Whether `input` is an SSH agent's named pipe, which a session may not
/// connect to.
pub fn agent_pipe(m: &Machine, input: &str) -> Option<Protected> {
    let res = resolve_all(input, &m.facts);
    res.forms.iter().any(|f| matches!(f, Parsed::Pipe(name) if AGENT_PIPES.contains(&name.as_str()))).then_some(crate::AGENT_SOCKET)
}

/// The Linux form a Windows name is judged as, for the first reading below a
/// profile or under a root of its own.
pub fn project(m: &Machine, input: &str) -> Option<String> {
    resolve(m, input).linux.into_iter().next()
}

/// A name's components below the first profile it lies in: the one a
/// table written for a home reads.
pub fn below_profile(m: &Machine, input: &str) -> Option<Vec<String>> {
    resolve(m, input).home.into_iter().next()
}
