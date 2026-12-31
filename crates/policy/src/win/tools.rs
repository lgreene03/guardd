//! System tools on Windows, by what their verb does, and what a session may
//! run of them.
//!
//! A tool is known by what it is, not where it sits: a program in a system
//! folder that only administrators can write, or one with a valid Microsoft
//! signature and the original file name the tool was made with, so a
//! Microsoft-signed copy in `Temp` is still `certutil`, and an unsigned file
//! called `certutil.exe` is not. The facts are the sensor's
//! ([`super::identity::WinCode`]). A tool is recognised even with a debugger
//! on it or foreign code in it, which an allowance would not stand for:
//! judging more is the safe way here.
//!
//! The verbs are those Microsoft's command-reference pages give, listed beside
//! each entry's source in its commit. Where a page is silent, the entry says
//! `UNVERIFIED`. A tool that only reads, listing a task or querying a service,
//! is not judged; a tool that acts is, by what it does: a job, a service or a
//! WMI object made (R-017's Windows form), a protection turned off or a log
//! cleared (R-037), credentials listed or copied (R-020), an account made or a
//! program run as another user (R-027), and the tools built for something else
//! that load, fetch or run what they are given (R-050). Interpreters, `cmd` and
//! PowerShell among them, are not judged by their names; PowerShell is judged by
//! the cmdlets its line names, which an `-EncodedCommand` hides.
//!
//! What a session may do is by its class, read from the two columns of
//! [`model::Profile`] that say how far it is trusted with files that run code
//! and with asking another program to act: an agent's is told what it does of
//! the tools built for something else; a script's is told of a local file and
//! refused a remote place or an inline script; code from outside is refused
//! them. What persists, impairs, reads credentials or elevates is refused to
//! every session. The developer's own is never judged.

use model::{Profile, Verdict};

use super::cmdline::Line;
use super::identity::{Signature, WinCode};
use super::path::{self, Parsed};
use super::psline;
use super::rules;
use super::subject::Subject;
use crate::{Bounded, Decision};

/// What a tool does that a rule is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Makes or changes a job, a service or a WMI object that runs later.
    Persist,
    /// Turns off or clears something the system keeps in place.
    Impair,
    /// Lists, saves or copies the credentials the system keeps.
    Credential,
    /// Makes an account or runs a program as another user.
    Elevate,
    /// Loads, fetches or runs what it is given, built for something else.
    Proxy,
    /// Fetches a file from a URL, built for something else.
    Fetch,
    /// Downloads, as a tool for it does: the network layer's own question.
    Download,
    /// Runs what its line does not show: PowerShell given an encoded command, a
    /// script file or standard input. Judged as a line that was cut, the worst
    /// reading: told to an agent, refused to every other session.
    Opaque,
    /// Runs a file on this machine that its line names and that is code in the tool's own
    /// language, a stylesheet: told to an agent, refused to every other session, since no
    /// session has a use for a program it was not given by a person.
    Code,
}

/// How a line is given what it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shape {
    /// A file on this machine, or nothing named.
    Local,
    /// A script on the line itself, as a `javascript:`, `vbscript:` or `about:` string
    /// (unverified: Microsoft documents the first as a browser's URL protocol
    /// and neither as a command-line form).
    Inline,
    /// A URL or a place on another machine ([`super::cmdline::remote`]).
    Remote,
}

/// How far a session is trusted, read from its profile: the two columns that
/// say whether it may write what runs code and whether it may ask another
/// program to act. A stricter profile is never a lower level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Agent,
    Script,
    Foothold,
}

/// The level of a session of this profile.
pub fn level(p: &Profile) -> Level {
    if p.asking_refused {
        Level::Foothold
    } else if p.planting_refused {
        Level::Script
    } else {
        Level::Agent
    }
}

/// What a run comes to, in the order of how strict it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Allow,
    Told,
    Refused,
}

/// How a line is told to act.
#[derive(Clone, Copy)]
pub enum Acts {
    /// The line has a word as written, a switch that starts as one of the
    /// names (`/name`, `-name` or `--name`), or a string anywhere in its text.
    Has { words: &'static [&'static str], switches: &'static [&'static str], text: &'static [&'static str] },
    /// The line has a word that starts as one of the contexts and a word that is
    /// one of the verbs: the tool's subcommand and what it does there.
    With { contexts: &'static [&'static str], verbs: &'static [&'static str] },
    /// The line acts unless every word on it is one of these, and none at all
    /// is the same: a tool whose run is the effect but for its help and its
    /// listings.
    UnlessOnly(&'static [&'static str]),
    /// The line has no words at all: a tool that, run bare, reads its commands
    /// from standard input, and so acts as a line cut short does.
    Bare,
    /// The line names one of these PowerShell commands, as the language reads it
    /// ([`super::psline`]).
    Cmdlets(&'static [&'static str]),
    /// The line names a PowerShell command of one of these verbs and one of these nouns:
    /// every verb of the group that changes what it acts on, for every noun the table
    /// refuses one of, so that a sibling of a refused cmdlet is refused with it.
    Verbs { verbs: &'static [&'static str], nouns: &'static [&'static str] },
    /// A reading of the PowerShell line that the cmdlets' own parameters need, given what
    /// the line was read to name.
    Ps(fn(&Line, &psline::Reading) -> bool),
    /// A reading of the line that the tool's own syntax needs.
    Custom(fn(&Line) -> bool),
}

impl std::fmt::Debug for Acts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Acts::Has { .. } => "Has",
            Acts::With { .. } => "With",
            Acts::UnlessOnly(_) => "UnlessOnly",
            Acts::Bare => "Bare",
            Acts::Cmdlets(_) => "Cmdlets",
            Acts::Verbs { .. } => "Verbs",
            Acts::Ps(_) => "Ps",
            Acts::Custom(_) => "Custom",
        })
    }
}

/// One tool, or one thing a tool does.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// The names the program is known by: its file name, folded, without `.exe`.
    pub names: &'static [&'static str],
    pub effect: Effect,
    pub acts: Acts,
    /// The ATT&CK rows it serves.
    pub rows: &'static [&'static str],
}

const HELP: &[&str] = &["/?", "-?"];

const fn has(words: &'static [&'static str], switches: &'static [&'static str], text: &'static [&'static str]) -> Acts {
    Acts::Has { words, switches, text }
}

/// The PowerShell hosts: Windows PowerShell, PowerShell 7, and the ISE, which takes a
/// file to run and no command, and is read as the others are since what it is given is read.
const PS: &[&str] = &["powershell", "pwsh", "powershell_ise"];

/// The verbs of PowerShell's approved list that change what they act on. For a noun
/// the table refuses any of them for, every one is refused; `Get`, `Test`, `Find`, `Show`
/// and `Measure`, which read, are not.
pub const CHANGING: &[&str] = &[
    "add", "clear", "copy", "disable", "enable", "grant", "invoke", "limit", "move", "new", "register", "remove", "rename", "reset", "restart", "resume", "revoke", "set", "start", "stop", "suspend", "unregister", "update",
];

/// The verbs that only read, which no noun is refused for.
pub const READING: &[&str] = &["get", "test", "find", "show", "measure"];

/// What a job, a service or a WMI object that runs later is made of: services, scheduled
/// tasks and jobs and their triggers, and the objects, methods and events of WMI and CIM.
/// The cmdlets are from Microsoft's module pages; that each noun is one of them is unverified
/// where no page was opened.
pub const PERSIST_NOUNS: &[&str] = &[
    "service", "scheduledtask", "scheduledjob", "scheduledjoboption", "jobtrigger", "wmiobject", "wmiinstance", "wmimethod", "wmievent", "ciminstance", "cimmethod", "cimindicationevent",
];

/// What a protection, a log or the firewall is made of: event logs, the firewall's rules,
/// profiles, settings and filters, Defender's preferences and threats, the execution policy,
/// access lists, restore points and process mitigations.
pub const IMPAIR_NOUNS: &[&str] = &[
    "eventlog",
    "netfirewallrule",
    "netfirewallprofile",
    "netfirewallsetting",
    "netfirewallportfilter",
    "netfirewalladdressfilter",
    "netfirewallapplicationfilter",
    "netfirewallservicefilter",
    "netfirewallinterfacefilter",
    "netfirewallinterfacetypefilter",
    "netfirewallsecurityfilter",
    "mppreference",
    "mpthreat",
    "executionpolicy",
    "acl",
    "computerrestore",
    "processmitigation",
];

/// What an account is made of: local users, groups and their members, and the directory's.
pub const ELEVATE_NOUNS: &[&str] = &["localuser", "localgroup", "localgroupmember", "aduser", "adgroup", "adgroupmember", "adaccountpassword", "adcomputer"];

/// The cmdlets that change a registry value or key, which are judged when the path they are
/// given is one that runs code.
const REGISTRY_CHANGING: &[&str] = &["set-itemproperty", "new-itemproperty", "set-item", "new-item", "copy-itemproperty", "rename-itemproperty", "clear-itemproperty", "remove-itemproperty"];

/// The registry keys whose values run code or load a library when the system or a user
/// starts, folded, with `\` for every separator: the run keys and their relatives, the
/// logon and shell values, a service's own key, image file execution options, the local
/// security authority's packages and the libraries every program loads. The registry model
/// of the places holds the full list; this is the coarse net a PowerShell line is read with.
const RUN_KEYS: &[&str] = &[
    "\\currentversion\\run",
    "\\policies\\explorer\\run",
    "\\currentversion\\winlogon",
    "\\image file execution options",
    "\\currentcontrolset\\services\\",
    "\\control\\lsa",
    "\\currentversion\\windows\\appinit_dlls",
];

/// Whether the PowerShell line changes a registry value or key that runs code.
fn ps_run_keys(line: &Line, r: &psline::Reading) -> bool {
    r.commands.iter().any(|c| REGISTRY_CHANGING.contains(&c.as_str())) && {
        let t = line.folded().replace('/', "\\");
        RUN_KEYS.iter().any(|k| t.contains(k))
    }
}

/// The key a word names, with a remote computer's `\\name\` in front of it taken
/// off (`reg`'s page gives that form), runs of backslashes made one, the long
/// root name short, and no backslash at its end.
fn key_of(word: &str) -> String {
    let rest = match word.strip_prefix("\\\\") {
        Some(r) => r.split_once('\\').map_or("", |(_, key)| key),
        None => word,
    };
    let mut key = String::new();
    for c in rest.chars() {
        if !(c == '\\' && key.ends_with('\\')) {
            key.push(c);
        }
    }
    let key = key.trim_end_matches('\\');
    match key.strip_prefix("hkey_local_machine").or_else(|| key.strip_prefix("hklm")) {
        Some(r) => format!("hklm{}", r.strip_prefix(':').unwrap_or(r)),
        None => key.to_owned(),
    }
}

/// Whether a key, as [`key_of`] gives it, is one that holds the account database or the
/// secrets of the system: the SAM and the SECURITY hives and what is under them; the SYSTEM
/// hive itself; and the Lsa key of the current control set or a numbered one and what is under
/// it, whose subkeys' class names hold the boot key that opens the others (that they do is
/// from knowledge of the hive, not a page: unverified). Any other key under SYSTEM is only a key.
fn is_hive_key(k: &str) -> bool {
    if k.starts_with("hklm\\sam") || k.starts_with("hklm\\security") || k == "hklm\\system" {
        return true;
    }
    let Some(rest) = k.strip_prefix("hklm\\system\\") else { return false };
    let mut parts = rest.split('\\');
    let set = parts.next().unwrap_or("");
    let numbered = set.strip_prefix("controlset").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    (set == "currentcontrolset" || numbered) && parts.next() == Some("control") && parts.next() == Some("lsa")
}

/// `reg save`, `reg export` and `reg copy` of a key that holds the secrets of the system
/// ([`is_hive_key`]), on this machine or on another: a copy goes where the account can read it. The
/// page opened for `save` says a remote computer is `\\name\` before the key, with HKLM valid;
/// that `export` and `copy` take the same form, that `HKLM:` and `HKLM\\SAM` name the same key, and
/// that `copy` of a key is read like `save` of it, are unverified.
fn reg_hives(line: &Line) -> bool {
    (line.has_word("save") || line.has_word("export") || line.has_word("copy")) && line.plain_words().iter().any(|w| is_hive_key(&key_of(w)))
}

/// The subcommand of `net`, and how many words after it are no switch.
fn net_sub(line: &Line) -> Option<(String, usize)> {
    let mut rest = line.args.iter().skip(1);
    let sub = rest.find(|a| !a.starts_with('/'))?.to_lowercase();
    Some((sub, rest.filter(|a| !a.starts_with('/')).count()))
}

/// `net user` and `net localgroup` and `net group` that make or remove an account or a
/// member, switch one on or off, or give a password: `net user NAME PASSWORD` changes
/// it, as the page for `net user` says, as does `net user NAME *`.
fn net_accounts(line: &Line) -> bool {
    match net_sub(line) {
        Some((sub, positional)) if sub == "user" => line.has_word("/add") || line.has_word("/delete") || line.has_switch("active") || positional >= 2,
        Some((sub, _)) if sub == "localgroup" || sub == "group" => line.has_word("/add") || line.has_word("/delete"),
        _ => false,
    }
}

/// `net accounts` with a switch, the password and logon policy of the machine (no
/// Learn page for it was found; its switches are those of a support article), and
/// `net share` that makes or ends a share (its archived page).
fn net_protections(line: &Line) -> bool {
    match net_sub(line) {
        Some((sub, _)) if sub == "accounts" => line.args.iter().skip(2).any(|a| a.starts_with('/') && !a.eq_ignore_ascii_case("/domain") && a != "/?"),
        Some((sub, _)) if sub == "share" => line.plain_words().iter().any(|w| w.contains('=')) || line.has_word("/delete") || line.has_switch("grant"),
        _ => false,
    }
}

/// `net use` that stores a credential (its archived page).
fn net_use(line: &Line) -> bool {
    net_sub(line).is_some_and(|(sub, _)| sub == "use") && line.has_switch("savecred")
}

/// `net use` that names another user for the connection, which stores nothing and is a
/// connection made as someone else (its archived page).
fn net_use_as(line: &Line) -> bool {
    net_sub(line).is_some_and(|(sub, _)| sub == "use") && line.has_switch("user:")
}

/// A word `netsh` takes for a command: as typed, or shortened to three letters or more
/// (that `netsh` accepts a shortened command is unverified).
fn typed(word: &str, full: &str) -> bool {
    word == full || (word.len() >= 3 && full.starts_with(word))
}

/// `netsh` that changes the firewall, as `advfirewall` or `firewall`, or adds a
/// helper, and any `netsh` that takes its commands from a script file or an alias
/// file or runs one: `-f`, `-a` and `exec`, which its page documents.
fn netsh_changes(line: &Line) -> bool {
    let w = line.plain_words();
    let context = w.iter().any(|x| x.len() >= 2 && ("advfirewall".starts_with(x.as_str()) || "firewall".starts_with(x.as_str()) || x.starts_with("advfirewall") || x.starts_with("firewall")));
    let verb = w.iter().any(|x| ["set", "add", "delete", "reset", "import"].iter().any(|v| typed(x, v)));
    (context && verb) || (line.has_word("helper") && w.iter().any(|x| typed(x, "add"))) || line.has_word("exec") || ["-f", "-a", "/f", "/a"].iter().any(|s| line.has_word(s)) || netsh_prompt(line)
}

/// `netsh` that names a context of the firewall, or `-c` and a context, and no command in it: it
/// opens that context's prompt, which reads the commands that follow from standard input, as the
/// bare tool does (that it does is from knowledge of the tool, not a page: unverified).
fn netsh_prompt(line: &Line) -> bool {
    let w = line.plain_words();
    let named = w.iter().any(|x| x.len() >= 2 && ("advfirewall".starts_with(x.as_str()) || "firewall".starts_with(x.as_str()) || x.starts_with("advfirewall") || x.starts_with("firewall")));
    let command = w.iter().any(|x| ["set", "add", "delete", "reset", "import", "export", "dump", "show", "monitor", "exec", "help"].iter().any(|v| typed(x, v)) || matches!(x.as_str(), "/?" | "-?" | "?" | "-f" | "/f" | "-a" | "/a"));
    (named || w.iter().any(|x| x == "-c" || x == "/c")) && !command
}

/// `wmic` with a namespace and no alias, or with `/interactive`: it opens a prompt that reads its
/// commands from standard input, as the bare tool does (that it does is from knowledge of the
/// tool, not a page: unverified).
fn wmic_prompt(line: &Line) -> bool {
    let positional = line.args.iter().skip(1).filter(|a| !a.starts_with(['/', '-'])).count();
    (line.has_switch("namespace") && positional == 0) || line.has_switch("interactive")
}

/// `netsh wlan` that shows a profile's key in clear (unverified: not on the page opened).
fn netsh_keys(line: &Line) -> bool {
    line.plain_words().iter().any(|x| typed(x, "wlan")) && line.has_word("key=clear")
}

/// `wmic` given a stylesheet or a script from far off with `/format`.
fn wmic_format_remote(line: &Line) -> bool {
    line.has_switch("format") && line.remote()
}

/// `wmic` given a stylesheet on this machine with `/format`, which is code that the tool runs: a
/// value with a separator, a drive or an extension is a file, and a name of one of its own formats,
/// `list` or `csv`, is none.
fn wmic_format_file(line: &Line) -> bool {
    line.plain_words().iter().any(|w| {
        let Some(rest) = w.strip_prefix(['/', '-']) else { return false };
        rest.split_once(':').is_some_and(|(n, v)| n == "format" && v.contains(['\\', '/', '.', ':']))
    })
}

/// `Start-Process` run as an administrator or another user: `-Verb RunAs`, or a `-Credential`
/// (a parameter that `-Cred` and the shorter starts of it name, as nothing else of
/// `Start-Process` starts with `c`).
fn ps_runas(line: &Line, r: &psline::Reading) -> bool {
    r.commands.iter().any(|c| c == "start-process") && (line.text_has("runas") || r.has_param("start-process", "credential"))
}

/// Every PowerShell command and alias of the table, folded, sorted and once each: what a
/// pattern is matched against.
pub fn ps_all_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        let mut v: Vec<String> = Vec::new();
        for e in ENTRIES {
            match e.acts {
                Acts::Cmdlets(names) => v.extend(names.iter().map(|n| (*n).to_owned())),
                Acts::Verbs { verbs, nouns } => v.extend(verbs.iter().flat_map(|verb| nouns.iter().map(move |noun| format!("{verb}-{noun}")))),
                _ => {}
            }
        }
        v.extend(psline::ALIASES.iter().flat_map(|(a, c)| [(*a).to_owned(), (*c).to_owned()]));
        v.extend(REGISTRY_CHANGING.iter().map(|c| (*c).to_owned()));
        v.sort_unstable();
        v.dedup();
        v
    })
}

/// Whether `name`, folded and with no alias to read, is a command the table judges or
/// names for another's sake.
pub fn ps_known(name: &str) -> bool {
    ps_all_names().binary_search_by(|n| n.as_str().cmp(name)).is_ok()
}

/// Every tool of the table.
pub const ENTRIES: &[Entry] = &[
    // A job, a service or a WMI object that runs later.
    Entry { names: &["schtasks"], effect: Effect::Persist, acts: has(&[], &["create", "change", "delete", "run", "end"], &[]), rows: &["T1053.005"] },
    // The verbs after `lock` are unverified: the pages for sc do not list triggerinfo, privs, sidtype or managedaccount.
    Entry {
        names: &["sc"],
        effect: Effect::Persist,
        acts: has(
            &["create", "config", "delete", "failure", "failureflag", "sdset", "start", "stop", "pause", "continue", "control", "description", "boot", "lock", "triggerinfo", "privs", "sidtype", "managedaccount"],
            &[],
            &[],
        ),
        rows: &["T1543.003", "T1569.002"],
    },
    // The page lists no verb; the global switches are from its context listing, and the verbs are unverified.
    Entry { names: &["wmic"], effect: Effect::Persist, acts: has(&["call", "create", "delete", "set"], &["node", "user", "password"], &[]), rows: &["T1047"] },
    Entry { names: &["wmic"], effect: Effect::Persist, acts: Acts::Bare, rows: &[] },
    Entry { names: &["wmic"], effect: Effect::Persist, acts: Acts::Custom(wmic_prompt), rows: &[] },
    Entry { names: &["wmic"], effect: Effect::Proxy, acts: Acts::Custom(wmic_format_remote), rows: &["T1220"] },
    Entry { names: &["wmic"], effect: Effect::Code, acts: Acts::Custom(wmic_format_file), rows: &["T1220"] },
    Entry { names: &["bitsadmin"], effect: Effect::Persist, acts: has(&[], &["setnotifycmdline"], &[]), rows: &["T1197"] },
    Entry { names: &["mofcomp"], effect: Effect::Persist, acts: Acts::UnlessOnly(HELP), rows: &["T1546.003"] },
    Entry { names: PS, effect: Effect::Persist, acts: Acts::Verbs { verbs: CHANGING, nouns: PERSIST_NOUNS }, rows: &["T1047", "T1053.005", "T1543.003", "T1546.003"] },
    Entry { names: PS, effect: Effect::Persist, acts: Acts::Ps(ps_run_keys), rows: &["T1547.001"] },
    // A protection, a log, a backup or the firewall.
    Entry {
        names: &["wevtutil"],
        effect: Effect::Impair,
        acts: has(&["cl", "clear-log", "sl", "set-log", "im", "install-manifest", "um", "uninstall-manifest"], &[], &[]),
        rows: &["T1685.001", "T1685.005"],
    },
    // `create` is unverified: the index page for vssadmin lists no create verb.
    Entry { names: &["vssadmin"], effect: Effect::Impair, acts: has(&["delete", "resize", "create"], &[], &[]), rows: &["T1490"] },
    Entry { names: &["wbadmin"], effect: Effect::Impair, acts: has(&["delete", "disable"], &[], &[]), rows: &["T1490"] },
    // The entry types and identifiers after /enum are unverified; the page lists /enum and /v as the reads.
    Entry {
        names: &["bcdedit"],
        effect: Effect::Impair,
        acts: Acts::UnlessOnly(&["/enum", "/v", "/?", "all", "active", "{current}", "{default}", "{bootmgr}"]),
        rows: &["T1490"],
    },
    Entry { names: &["netsh"], effect: Effect::Impair, acts: Acts::Custom(netsh_changes), rows: &["T1686.003"] },
    Entry { names: &["netsh"], effect: Effect::Impair, acts: Acts::Bare, rows: &[] },
    Entry { names: &["auditpol"], effect: Effect::Impair, acts: has(&[], &["set", "clear", "remove", "restore"], &[]), rows: &["T1685.001"] },
    Entry { names: &["fsutil"], effect: Effect::Impair, acts: Acts::With { contexts: &["usn"], verbs: &["deletejournal", "createjournal"] }, rows: &[] },
    Entry { names: &["cipher"], effect: Effect::Impair, acts: has(&[], &["w"], &[]), rows: &[] },
    // Adding a certificate to a store, or removing one: the certutil page.
    Entry { names: &["certutil"], effect: Effect::Impair, acts: has(&[], &["addstore", "delstore"], &[]), rows: &[] },
    Entry { names: &["net", "net1"], effect: Effect::Impair, acts: Acts::Custom(net_protections), rows: &[] },
    Entry { names: PS, effect: Effect::Impair, acts: Acts::Verbs { verbs: CHANGING, nouns: IMPAIR_NOUNS }, rows: &["T1685", "T1685.005", "T1686.003"] },
    // The credentials the system keeps.
    Entry { names: &["reg"], effect: Effect::Credential, acts: Acts::Custom(reg_hives), rows: &["T1003.002", "T1003.004"] },
    // No Microsoft page for vaultcmd was found: unverified.
    Entry { names: &["cmdkey", "vaultcmd"], effect: Effect::Credential, acts: Acts::UnlessOnly(&["/?"]), rows: &["T1555.004"] },
    Entry { names: &["ntdsutil"], effect: Effect::Credential, acts: Acts::UnlessOnly(&["/?", "help"]), rows: &["T1003.003"] },
    // diskshadow: no page was opened, unverified.
    Entry { names: &["diskshadow"], effect: Effect::Credential, acts: Acts::UnlessOnly(HELP), rows: &["T1003.003"] },
    Entry { names: &["esentutl"], effect: Effect::Credential, acts: has(&[], &["y"], &[]), rows: &["T1003.003"] },
    Entry { names: &["klist"], effect: Effect::Credential, acts: Acts::UnlessOnly(HELP), rows: &["T1558"] },
    // A tool that reads its commands from standard input when run bare acts as a cut line does.
    Entry { names: &["ntdsutil", "klist", "diskshadow"], effect: Effect::Credential, acts: Acts::Bare, rows: &[] },
    Entry { names: &["netsh"], effect: Effect::Credential, acts: Acts::Custom(netsh_keys), rows: &[] },
    Entry { names: &["net", "net1"], effect: Effect::Credential, acts: Acts::Custom(net_use), rows: &[] },
    Entry { names: &["net", "net1"], effect: Effect::Elevate, acts: Acts::Custom(net_use_as), rows: &[] },
    // An account, or a program run as another.
    Entry { names: &["runas"], effect: Effect::Elevate, acts: Acts::UnlessOnly(&["/?", "/showtrustlevels"]), rows: &[] },
    Entry { names: &["net", "net1"], effect: Effect::Elevate, acts: Acts::Custom(net_accounts), rows: &["T1098.007", "T1136.001"] },
    Entry { names: PS, effect: Effect::Elevate, acts: Acts::Verbs { verbs: CHANGING, nouns: ELEVATE_NOUNS }, rows: &["T1098.007", "T1136.001"] },
    Entry { names: PS, effect: Effect::Elevate, acts: Acts::Ps(ps_runas), rows: &[] },
    // Built for something else, and run to load, fetch or run what they are given.
    Entry { names: &["mshta"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.005"] },
    Entry { names: &["regsvr32"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.010"] },
    Entry { names: &["rundll32"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.011"] },
    Entry { names: &["msiexec"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.007"] },
    Entry { names: &["cmstp"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.003"] },
    Entry { names: &["odbcconf"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.008"] },
    Entry { names: &["installutil"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.004"] },
    Entry { names: &["regasm", "regsvcs"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.009"] },
    // No Microsoft page for mavinject, verclsid or regedit's silent forms was found: unverified.
    Entry { names: &["mavinject"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.013"] },
    Entry { names: &["verclsid"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.012"] },
    Entry { names: &["regedit"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &[] },
    Entry { names: &["msbuild"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1127", "T1127.001"] },
    Entry { names: &["forfiles", "pcalua"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1202"] },
    Entry { names: &["hh"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.001"] },
    Entry { names: &["control"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.002"] },
    Entry { names: &["mmc"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1218.014"] },
    Entry { names: &["syncappvpublishingserver"], effect: Effect::Proxy, acts: Acts::UnlessOnly(HELP), rows: &["T1216", "T1216.002"] },
    // What the line does not show: PowerShell given its command encoded, in a file or on standard input, a script run by any route, a string it builds.
    Entry { names: PS, effect: Effect::Opaque, acts: Acts::Ps(|_, r| r.unread), rows: &[] },
    // A fetch by a tool built for something else.
    Entry { names: &["certutil"], effect: Effect::Fetch, acts: has(&[], &["urlcache", "verifyctl", "urlfetch", "url"], &[]), rows: &["T1105"] },
    Entry { names: &["bitsadmin"], effect: Effect::Fetch, acts: has(&[], &["transfer", "addfile", "addfileset", "addfilewithranges"], &[]), rows: &["T1105", "T1197"] },
    // A download as a tool for it makes one: the network layer's.
    Entry { names: &["curl"], effect: Effect::Download, acts: Acts::UnlessOnly(HELP), rows: &["T1105"] },
    Entry { names: PS, effect: Effect::Download, acts: Acts::Cmdlets(&["invoke-webrequest", "invoke-restmethod", "start-bitstransfer"]), rows: &["T1105"] },
];

/// The rows of the Windows group of process starts that no table can name, and
/// why.
pub const NO_MECHANISM: &[(&str, &str)] = &[
    ("T1027.007", "dynamic API resolution happens inside a program, not at a process start"),
    ("T1027.012", "a link file's icon is met before code runs here"),
    ("T1036.007", "a double file extension is a name a person is shown, before code runs here"),
    ("T1059.003", "cmd is an interpreter, and an interpreter is not judged by its name"),
    ("T1059.010", "AutoHotKey and AutoIT are interpreters, not judged by their names"),
    ("T1087.003", "discovering an email account is behaviour, the analyser's"),
    ("T1091", "spreading through removable media is met before code runs here"),
    ("T1127.002", "ClickOnce runs through the deployment service and a shell handler, which no tool of the table is; unverified"),
    ("T1127.003", "JamPlus is a build tool of a third party, not a system tool"),
    ("T1216.001", "PubPrn is a script a script host runs, not an image the table can know"),
    ("T1221", "a template that fetches a template is met before code runs here"),
    ("T1482", "discovering domain trusts is behaviour, the analyser's"),
    ("T1559.001", "COM is a conversation inside programs, not a process start"),
    ("T1559.002", "DDE is a conversation inside programs, not a process start"),
    ("T1563.002", "hijacking a remote desktop session is a change of session the system makes, which the network layer sees as a connection"),
    ("T1564.010", "a command line that changes after the process starts is read by the sensor, which a table cannot be"),
    ("T1615", "discovering Group Policy is behaviour, the analyser's"),
    ("T1679", "selective exclusion is behaviour, the analyser's; unverified, the row's page not opened"),
    ("T1698", "an indirect prompt injection is a model's input, not a process start"),
    ("T1699", "a direct prompt injection is a model's input, not a process start"),
];

/// Every ATT&CK row an entry serves, sorted and once each.
pub fn rows() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ENTRIES.iter().flat_map(|e| e.rows.iter().copied()).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Every name a tool is known by, sorted and once each.
pub fn names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ENTRIES.iter().flat_map(|e| e.names.iter().copied()).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The name of a program in a place a system tool lives and only administrators
/// can write: below the system folder, the 32-bit one or the redirected one, or
/// in the .NET Framework's folders (unverified: the pages for its tools give no
/// folder), on any root but another machine's.
fn system_name(code: &WinCode<'_>) -> Option<String> {
    if !code.file.is_some_and(|f| f.admin_only) {
        return None;
    }
    let Parsed::Located(l) = path::parse(code.path) else { return None };
    // The folders, and the tools, so that an 8.3 alias of the name of either is read as it.
    let tools: Vec<String> = names().into_iter().flat_map(|n| [n.to_owned(), format!("{n}.exe")]).collect();
    let extra: Vec<&str> = ["windows", "system32", "syswow64", "sysnative", "microsoft.net", "framework", "framework64"].into_iter().chain(tools.iter().map(String::as_str)).collect();
    for r in l.readings(&extra) {
        if matches!(r.root, path::Root::Unc { .. }) {
            continue;
        }
        let p: Vec<&str> = r.parts.iter().map(String::as_str).collect();
        let below = matches!(p.as_slice(), ["windows", "system32" | "syswow64" | "sysnative", _, ..] | ["windows", "microsoft.net", "framework" | "framework64", _, _]);
        if let (true, Some(last)) = (below, p.last()) {
            return Some(last.strip_suffix(".exe").unwrap_or(last).to_owned());
        }
    }
    None
}

/// Every tool of the table a program is known as: by its file name, where it is in a
/// place only administrators can write that a system tool lives in, and by the
/// original file name of its version resource, with `.exe` or `.dll` taken off, where
/// it has a valid Microsoft signature. The two can differ, as for a signed `reg.exe`
/// stored as `curl.exe`, and a program is judged as each. `pwsh.exe`'s original name is
/// `pwsh.dll`, which is why `.dll` is taken off (unverified: from how .NET programs are
/// built, no page opened says it).
pub fn tools_of(code: &WinCode<'_>) -> Vec<&'static str> {
    let fold = |s: &str| super::names::fold(s);
    let by_name = |n: &str| names().into_iter().find(|t| *t == n);
    let mut out = Vec::new();
    if let Some(n) = system_name(code).and_then(|n| by_name(&fold(&n))) {
        out.push(n);
    }
    if code.signature == Signature::Valid && code.microsoft {
        let original = code.original_name.map(fold).unwrap_or_default();
        let bare = original.strip_suffix(".exe").or_else(|| original.strip_suffix(".dll")).unwrap_or(&original);
        if let Some(n) = by_name(bare)
            && !out.contains(&n)
        {
            out.push(n);
        }
    }
    out
}

/// Which tool of the table a program is, if any: the first of [`tools_of`].
pub fn tool_of(code: &WinCode<'_>) -> Option<&'static str> {
    tools_of(code).into_iter().next()
}

/// The tools that read response files, a name with `@` in front of it standing
/// for the arguments in that file: MSBuild does (its page on response files).
/// Every other tool is taken not to, since `@` means other things in most
/// programs: a splat, a hash table or an array in PowerShell, a scoped package
/// of npm. The compilers and linkers that read them are no tool of the table.
const READS_RESPONSE_FILES: &[&str] = &["msbuild"];

/// Whether the tool called `tool` reads response files.
pub fn reads_response_files(tool: &str) -> bool {
    READS_RESPONSE_FILES.contains(&tool)
}

/// How the line is given what it runs.
fn shape(line: &Line) -> Shape {
    if line.remote() {
        Shape::Remote
    } else if ["javascript:", "vbscript:", "about:"].iter().any(|s| line.mentions(s)) {
        Shape::Inline
    } else {
        Shape::Local
    }
}

impl Acts {
    /// Whether the line acts. Every test is of what is on the line, so a line
    /// given more arguments acts as it did.
    fn on(&self, line: &Line, ps: &std::cell::OnceCell<psline::Reading>) -> bool {
        let read = || ps.get_or_init(|| psline::read(line));
        match self {
            Acts::Has { words, switches, text } => words.iter().any(|w| line.has_word(w)) || switches.iter().any(|s| line.has_switch(s)) || text.iter().any(|t| line.text_has(t)),
            Acts::With { contexts, verbs } => contexts.iter().any(|c| line.mentions(c)) && verbs.iter().any(|v| line.has_word(v)),
            Acts::UnlessOnly(allowed) => !line.only_words(allowed),
            Acts::Bare => line.plain_words().is_empty(),
            Acts::Cmdlets(names) => {
                let found = &read().commands;
                names.iter().any(|n| found.iter().any(|c| c == n))
            }
            Acts::Verbs { verbs, nouns } => read().commands.iter().any(|c| c.split_once('-').is_some_and(|(v, n)| verbs.contains(&v) && nouns.contains(&n))),
            Acts::Ps(f) => f(line, read()),
            Acts::Custom(f) => f(line),
        }
    }
}

impl Effect {
    /// What a session of this level comes to for a run of the effect, in the
    /// shape the line gives. Never less strict for a stricter level.
    fn outcome(self, shape: Shape, level: Level) -> Outcome {
        match (self, level) {
            (Effect::Persist | Effect::Impair | Effect::Credential | Effect::Elevate, _) => Outcome::Refused,
            (_, Level::Foothold) => Outcome::Refused,
            (Effect::Code, Level::Script) => Outcome::Refused,
            (Effect::Proxy, Level::Script) if shape != Shape::Local => Outcome::Refused,
            (Effect::Opaque, Level::Script) => Outcome::Refused,
            (Effect::Fetch, Level::Script) if shape == Shape::Remote => Outcome::Refused,
            _ => Outcome::Told,
        }
    }

    fn rule(self) -> &'static str {
        match self {
            Effect::Persist => rules::JOBS,
            Effect::Impair => rules::SYSTEM_SETTINGS,
            Effect::Credential => rules::CREDENTIAL_STORE,
            Effect::Elevate => rules::ADMINISTRATOR,
            Effect::Proxy | Effect::Fetch | Effect::Opaque | Effect::Code => rules::PROXY_EXECUTION,
            Effect::Download => crate::net::RULE,
        }
    }

    fn reason(self, outcome: Outcome) -> &'static str {
        match (self, outcome) {
            (Effect::Persist, _) => "a job, a service or a WMI object made or changed from a session, which would run outside it",
            (Effect::Impair, _) => "a protection of the system, its logs, its backups or its firewall turned off or cleared from a session",
            (Effect::Credential, _) => "the credentials the system keeps listed, saved or copied from a session",
            (Effect::Elevate, _) => "an account made or changed, or a program run or a connection made as another user, from a session",
            (Effect::Code, Outcome::Told) => "a system tool built for something else run with a script of its own, a stylesheet, from a session",
            (Effect::Code, _) => "a system tool built for something else run with a script of its own, a stylesheet, by code that has no use for it",
            (Effect::Proxy, Outcome::Told) => "a system tool built for something else run from a session",
            (Effect::Proxy, _) => "a system tool built for something else run with content from far off or a script on the line, or by code from outside that has no use for it",
            (Effect::Opaque, Outcome::Told) => "a system tool built for something else run with a command that Guard cannot read, from a session",
            (Effect::Opaque, _) => "a system tool built for something else run with a command that Guard cannot read, by code that has no use for it",
            (Effect::Fetch, Outcome::Told) => "a file fetched by a system tool built for something else, from a session",
            (Effect::Fetch, _) => "a file fetched from a URL by a system tool built for something else, by code from outside",
            (Effect::Download, Outcome::Told) => "a download by a command line tool from a session",
            (Effect::Download, _) => "a download by a command line tool from code from outside",
        }
    }

    /// Whether a line cut short is taken to act: every effect but a download,
    /// whose arguments the destination's own rule reads.
    fn cut_acts(self) -> bool {
        self != Effect::Download
    }
}

/// A decision, and how the line was given what it ran, as a block's detail names it: `unread` where
/// the line cannot be read or its command is not on it, else `remote`, `inline` or `local`. The
/// words of a notification are chosen by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judged {
    pub decision: Decision,
    pub detail: &'static str,
}

impl Judged {
    const ALLOW: Judged = Judged { decision: Decision::ALLOW, detail: "local" };

    fn rank(&self) -> u8 {
        match self.decision.would {
            Verdict::Allow => 0,
            Verdict::Log => 1,
            Verdict::Deny => 2,
        }
    }
}

/// The decision for the tool called `tool` (a name of [`names`]) run with `line` by a session
/// held by `profile`, and how the line was given what it ran: the strictest of what each of its
/// entries that acts comes to.
pub fn judge_with(profile: &Profile, tool: &str, line: &Line) -> Judged {
    let level = level(profile);
    // What a line that was cut, or whose arguments are in a file the program reads,
    // was given is not known, so it is taken as the worst.
    let blind = !line.whole() || (line.names_response_file() && reads_response_files(tool));
    let shape = if blind { Shape::Remote } else { shape(line) };
    let ps = std::cell::OnceCell::new();
    let mut worst: Option<(Outcome, Effect)> = None;
    for e in ENTRIES.iter().filter(|e| e.names.contains(&tool)) {
        if !((blind && e.effect.cut_acts()) || e.acts.on(line, &ps)) {
            continue;
        }
        let o = e.effect.outcome(shape, level);
        if worst.is_none_or(|(w, _)| o > w) {
            worst = Some((o, e.effect));
        }
    }
    let detail = |e: Effect| match (blind || e == Effect::Opaque, shape) {
        (true, _) => "unread",
        (false, Shape::Remote) => "remote",
        (false, Shape::Inline) => "inline",
        (false, Shape::Local) => "local",
    };
    match worst {
        Some((Outcome::Refused, e)) => Judged { decision: Decision { would: Verdict::Deny, rule: Some(e.rule()), reason: e.reason(Outcome::Refused) }, detail: detail(e) },
        Some((Outcome::Told, e)) => Judged { decision: Decision { would: Verdict::Log, rule: Some(e.rule()), reason: e.reason(Outcome::Told) }, detail: detail(e) },
        _ => Judged::ALLOW,
    }
}

/// The decision for the tool called `tool` run with `line` by a session held by `profile`.
pub fn decide_with(profile: &Profile, tool: &str, line: &Line) -> Decision {
    judge_with(profile, tool, line).decision
}

/// The decision for a run of the tool called `tool`, with its line, from the process `who`, if it
/// is in a session, held as its subject says. The developer's own, in none, is never judged.
pub fn decide_tool(tool: &str, line: &Line, who: Option<&Subject<'_>>) -> Decision {
    who.map_or(Decision::ALLOW, |s| decide_with(&s.profile, tool, line))
}

/// The decision for a run of the program `code`, as each tool of the table it is known
/// as ([`tools_of`]) would judge it, the strictest of them, and how the line was given what it ran.
pub fn judge_run(code: &WinCode<'_>, line: &Line, who: Option<&Subject<'_>>) -> Judged {
    let Some(s) = who else { return Judged::ALLOW };
    tools_of(code).into_iter().map(|tool| judge_with(&s.profile, tool, line)).fold(Judged::ALLOW, |worst, j| if j.rank() > worst.rank() { j } else { worst })
}

/// The decision for a run of the program `code`, as each tool of the table it is known as would
/// judge it, the strictest of them ([`judge_run`]).
pub fn decide_run(code: &WinCode<'_>, line: &Line, who: Option<&Subject<'_>>) -> Decision {
    judge_run(code, line, who).decision
}

/// How many sessions' told tools are remembered.
pub const MAX_TOLD: usize = 4096;

/// The sessions and tools already told of, so that each is told once: bounded,
/// forgetting the least recently told first.
#[derive(Debug)]
pub struct Told(Bounded<(String, &'static str), ()>);

impl Default for Told {
    fn default() -> Self {
        Told(Bounded::new(MAX_TOLD))
    }
}

impl Told {
    /// Whether `tool` is told of for `session` now, that is, not before: true
    /// the first time, false each time after, until it is forgotten.
    pub fn first(&mut self, session: &str, tool: &'static str) -> bool {
        let key = (session.to_owned(), tool);
        if self.0.contains(&key) {
            return false;
        }
        self.0.insert(key, ());
        true
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }
}
