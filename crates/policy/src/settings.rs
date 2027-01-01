//! The machine's settings, rule R-037. A session has no reason to switch
//! the firewall or the packet filter off, to weaken the system's policy on
//! what may run, to change System Integrity Protection or a firmware
//! variable, to erase or repartition a disk, to write to a disk's device, to
//! turn FileVault off, to change the network settings or the configuration
//! profiles, or to erase or silence the system's logs. Each is refused to every session, an agent's
//! among them, root or not, by the program's arguments as the exec gives
//! them; each form is from the program's own manual or usage on macOS 26.
//! A program is judged as a change unless its arguments are one of the forms
//! that only read, or its arguments were not read whole. These are the stock
//! tools: a program a session builds could ask the system's frameworks
//! itself, as the account tools' known limit says. Outside any session
//! nothing here applies, and no exception or pause uncovers a refusal.
//!
//! The mark macOS puts on a downloaded file, which has Gatekeeper check it
//! before it first runs, is the file's own and not the machine's. Its removal
//! from a file outside a session's project is told and never refused, since
//! installers and package managers take it off what they install.

mod further;

pub use further::Further;
use model::{AgentTag, Verdict};

use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-037";

/// The machine's settings, as a protected thing.
pub const SETTINGS: Protected = Protected {
    rule: RULE,
    what: "machine settings",
    credential: Credential::Settings,
    tier: Tier::Zero,
};

/// A program that changes the machine's settings, judged here by its
/// arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    /// `socketfilterfw`, the Application Firewall's control program.
    Socketfilterfw,
    Pfctl,
    Spctl,
    Csrutil,
    Nvram,
    Diskutil,
    Dd,
    Asr,
    /// A `newfs_*` program, which formats a device.
    Newfs,
    /// `log`, which can erase the system's logs and change how they are kept.
    Log,
    /// `fdisk`, `gpt` and `pdisk`, which write a disk's partition table.
    Fdisk,
    Gpt,
    Pdisk,
    /// `fdesetup`, which turns FileVault on and off and changes who may unlock.
    Fdesetup,
    Networksetup,
    /// `profiles`, which changes the configuration profiles installed.
    Profiles,
    /// One of the further programs' table.
    Further(Further),
}

/// The tools by path and Apple signing identifier, as `codesign -dv`
/// reports them on macOS 26.
const SOCKETFILTERFW: (&str, &str) = ("/usr/libexec/ApplicationFirewall/socketfilterfw", "com.apple.ALF.ApplicationFirewall");
const PFCTL: (&str, &str) = ("/sbin/pfctl", "com.apple.pfctl");
const SPCTL: (&str, &str) = ("/usr/sbin/spctl", "com.apple.spctl");
const CSRUTIL: (&str, &str) = ("/usr/bin/csrutil", "com.apple.csrutil");
const NVRAM: (&str, &str) = ("/usr/sbin/nvram", "com.apple.nvram");
const DISKUTIL: (&str, &str) = ("/usr/sbin/diskutil", "com.apple.diskutil");
const DD: (&str, &str) = ("/bin/dd", "com.apple.dd");
const ASR: (&str, &str) = ("/usr/sbin/asr", "com.apple.asr");
const LOG: (&str, &str) = ("/usr/bin/log", "com.apple.log");
const FDISK: (&str, &str) = ("/usr/sbin/fdisk", "com.apple.fdisk");
const GPT: (&str, &str) = ("/usr/sbin/gpt", "com.apple.gpt");
const PDISK: (&str, &str) = ("/usr/sbin/pdisk", "com.apple.pdisk");
const FDESETUP: (&str, &str) = ("/usr/bin/fdesetup", "com.apple.fdesetup");
const NETWORKSETUP: (&str, &str) = ("/usr/sbin/networksetup", "com.apple.networksetup");
const PROFILES: (&str, &str) = ("/usr/bin/profiles", "com.apple.profiles");
/// Each `newfs_*` program's signing identifier begins so.
const NEWFS_ID: &str = "com.apple.newfs_";

/// Whether `path` is a `newfs_*` program where macOS keeps them: in `/sbin`,
/// or in a file system bundle's resources, where `/sbin`'s are links to.
fn newfs_path(path: &str) -> bool {
    let Some(p) = crate::normalise(path) else {
        return false;
    };
    match p.as_slice() {
        [sbin, name] => sbin == "sbin" && name.len() > "newfs_".len() && name.starts_with("newfs_"),
        [system, library, filesystems, bundle, contents, resources, name] => {
            [system, library, filesystems, contents, resources] == ["system", "library", "filesystems", "contents", "resources"]
                && bundle.ends_with(".fs")
                && name.len() > "newfs_".len()
                && name.starts_with("newfs_")
        }
        _ => false,
    }
}

/// Which of these programs an exec runs, if any: by its path, or by its Apple
/// signing identifier on a platform binary, so a copy elsewhere is still
/// known and an ad hoc file that only claims the identifier is not.
pub fn tool(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Tool> {
    let named = |(at, id): (&str, &str)| crate::same_path(path, at) || (platform && signing_id == Some(id));
    [
        (SOCKETFILTERFW, Tool::Socketfilterfw),
        (PFCTL, Tool::Pfctl),
        (SPCTL, Tool::Spctl),
        (CSRUTIL, Tool::Csrutil),
        (NVRAM, Tool::Nvram),
        (DISKUTIL, Tool::Diskutil),
        (DD, Tool::Dd),
        (ASR, Tool::Asr),
        (LOG, Tool::Log),
        (FDISK, Tool::Fdisk),
        (GPT, Tool::Gpt),
        (PDISK, Tool::Pdisk),
        (FDESETUP, Tool::Fdesetup),
        (NETWORKSETUP, Tool::Networksetup),
        (PROFILES, Tool::Profiles),
    ]
    .into_iter()
    .find(|(program, _)| named(*program))
    .map(|(_, tool)| tool)
    .or_else(|| (newfs_path(path) || (platform && signing_id.is_some_and(|id| id.starts_with(NEWFS_ID) && id.len() > NEWFS_ID.len()))).then_some(Tool::Newfs))
    .or_else(|| Further::of(path, signing_id.filter(|_| platform)).map(Tool::Further))
}

/// The firewall's options that only report, from `socketfilterfw -h`; the
/// others, `--set*`, `--add`, `--remove`, `--blockapp` and `--unblockapp`,
/// change it, and any option not known is taken for a change.
const ALF_READS: [&str; 7] = [
    "-h",
    "--getglobalstate",
    "--getblockall",
    "--listapps",
    "--getappblocked",
    "--getallowsigned",
    "--getstealthmode",
];

/// pfctl's options that take a value (`man pfctl`, macOS 26).
const PFCTL_TAKES: &str = "aDFfiKkopsTtxX";
/// Those that change nothing by themselves: output and selection options,
/// `-s`, which shows, and those that only shape what `-f` would load, which
/// is judged apart. Every other option, `-e`, `-E`, `-d`, `-X`, `-F`, `-k`,
/// `-K`, `-x` and any not known, changes the packet filter.
const PFCTL_QUIET: &str = "AaDghilMmNOopqRrstv";

/// Whether a `-T` command only shows a table or tests an address against
/// it, by any beginning, as pfctl takes them.
fn table_reads(command: &str) -> bool {
    let command = command.to_ascii_lowercase();
    !command.is_empty() && ("show".starts_with(&command) || "test".starts_with(&command))
}

/// Whether pfctl's arguments, argv[0] first, change the packet filter: any
/// option not known to leave it alone, a table command that is not a show or
/// a test, and `-f`, which loads rules, unless `-n`, which only parses them,
/// came before it. Options are read wherever they stand, since which
/// of them end the options is not known.
fn pfctl_changes(args: &[String]) -> bool {
    let mut parse_only = false;
    let mut rest = args.iter().skip(1);
    while let Some(a) = rest.next() {
        if a == "--" {
            break;
        }
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else {
            continue;
        };
        for (at, c) in cluster.char_indices() {
            let attached = &cluster[at + c.len_utf8()..];
            let takes = PFCTL_TAKES.contains(c);
            let value = match (takes, attached.is_empty()) {
                (false, _) => None,
                (true, false) => Some(attached),
                (true, true) => rest.next().map(String::as_str),
            };
            match c {
                'n' => parse_only = true,
                'f' if parse_only => {}
                'T' if value.is_none_or(table_reads) => {}
                c if PFCTL_QUIET.contains(c) => {}
                _ => return true,
            }
            if takes {
                break;
            }
        }
    }
    false
}

/// spctl's options that only assess or report or shape an assessment, from
/// `man spctl`: the others, the global switches, the rule edits, and any not
/// known, change the policy, however the assessment's own options come with
/// them. `--type` and `--context` take a value.
const SPCTL_PLAIN: [&str; 10] = [
    "assess",
    "status",
    "disable-status",
    "continue",
    "ignore-cache",
    "no-cache",
    "raw",
    "verbose",
    "type",
    "context",
];

/// Whether spctl's arguments, argv[0] first, change the system's policy: any
/// option that is not one of [`SPCTL_PLAIN`], the developer-mode command, and
/// the kernel extension consent's commands but its two reads, `status` and
/// `list`. An assessment, with the options that shape it, is read.
fn spctl_changes(args: &[String]) -> bool {
    let mut rest = args.iter().skip(1);
    while let Some(a) = rest.next() {
        if a == "--" {
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, joined) = long.split_once('=').map_or((long, false), |(name, _)| (name, true));
            if !SPCTL_PLAIN.contains(&name) {
                return true;
            }
            if matches!(name, "type" | "context") && !joined {
                rest.next();
            }
        } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (at, c) in cluster.char_indices() {
                match c {
                    'a' | 'v' => {}
                    't' => {
                        if at + 1 == cluster.len() {
                            rest.next();
                        }
                        break;
                    }
                    _ => return true,
                }
            }
        } else {
            match a.to_ascii_lowercase().as_str() {
                "developer-mode" => return true,
                "kext-consent" if rest.next().is_some_and(|action| !["status", "list"].contains(&action.to_ascii_lowercase().as_str())) => return true,
                _ => {}
            }
        }
    }
    false
}

/// Whether csrutil's arguments, argv[0] first, give a command that is not a
/// report: `status`, with the two groups it may be asked of, is the one
/// that only reports; every other command, `enable`, `disable`, `clear`, any
/// option and any word not known, changes the configuration.
fn csrutil_changes(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| !["status", "allow-research-guests", "authenticated-root"].contains(&a.to_ascii_lowercase().as_str()))
}

/// Whether nvram's arguments, argv[0] first, set, delete or clear a
/// variable, or write them: a name given a value, which holds an `=`, and any
/// option but `-p`, which prints them all, and `-x`, which prints in XML.
fn nvram_changes(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| match a.strip_prefix('-').filter(|c| !c.is_empty()) {
        Some(cluster) => cluster.chars().any(|c| !matches!(c, 'p' | 'x')),
        None => a.contains('='),
    })
}

/// diskutil's verbs that erase, repartition, resize or format, from its own
/// usage on macOS 26, lower case. Those that mount, unmount, list, inform,
/// rename and verify are not here.
const DISKUTIL_ERASES: [&str; 12] = [
    "erasedisk",
    "erasevolume",
    "reformat",
    "eraseoptical",
    "zerodisk",
    "randomdisk",
    "secureerase",
    "partitiondisk",
    "splitpartition",
    "mergepartitions",
    "resizevolume",
    "addpartition",
];
/// Those of `diskutil apfs`: those that delete, erase or resize, those that
/// make a container on a disk, and those that change who can unlock a volume
/// or whether it is encrypted.
const APFS_ERASES: [&str; 11] = [
    "deletecontainer",
    "deletevolume",
    "deletevolumegroup",
    "erasevolume",
    "deletesnapshot",
    "resizecontainer",
    "create",
    "createcontainer",
    "decryptvolume",
    "encryptvolume",
    "changepassphrase",
];
/// `diskutil appleRAID` and `diskutil coreStorage` each have those that
/// delete a set or a group, make one on disks, add a disk to one, take one
/// from it, or convert or update one.
const RAID_ERASES: [&str; 6] = ["delete", "create", "add", "remove", "enable", "update"];

/// Whether diskutil's arguments, argv[0] first, give a verb that erases: the
/// verb is the first word that is not an option or `quiet`, and for the
/// three that take a verb of their own, the next.
fn diskutil_changes(args: &[String]) -> bool {
    let mut words = args.iter().skip(1).filter(|a| !a.starts_with('-')).map(|a| a.to_ascii_lowercase()).filter(|a| a != "quiet");
    let Some(verb) = words.next() else {
        return false;
    };
    let group: &[&str] = match verb.as_str() {
        "apfs" | "ap" => &APFS_ERASES,
        "appleraid" | "ar" | "corestorage" | "cs" => &RAID_ERASES,
        _ => return DISKUTIL_ERASES.contains(&verb.as_str()),
    };
    words.next().is_some_and(|sub| group.contains(&sub.as_str()))
}

/// Whether `name`, as a program started in `cwd` reads it, is a disk's
/// device: the path, with `.`, `..` and repeated slashes resolved, is
/// `/dev/disk` or `/dev/rdisk`, then a number and whatever follows it, as
/// `/dev/rdisk3s1` is, in any case. A name that is not absolute is a file
/// of the working folder's, so a bare `disk1.img` is no device, and with the
/// working folder not known it is judged no device, as a link to one is.
fn disk_device(name: &str, cwd: Option<&str>) -> bool {
    let path = if name.starts_with('/') {
        name.to_owned()
    } else {
        match cwd {
            Some(folder) => format!("{folder}/{name}"),
            None => return false,
        }
    };
    match crate::normalise(&path).as_deref() {
        Some([dev, base]) if dev == "dev" => {
            ["disk", "rdisk"].iter().any(|p| base.strip_prefix(p).is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit())))
        }
        _ => false,
    }
}

/// Whether dd's arguments, argv[0] first, write to a disk's device: an
/// `of=` operand that names one. A read from one, `if=`, is not.
fn dd_changes(args: &[String], cwd: Option<&str>) -> bool {
    args.iter().skip(1).any(|a| a.split_once('=').is_some_and(|(key, value)| key.eq_ignore_ascii_case("of") && disk_device(value, cwd)))
}

/// Whether asr's arguments, argv[0] first, write over a disk: every form
/// but the verbs that do not, `info`, `imagescan`, `server`, `help` and
/// `version`. `restore` and `restoreexact` are verbs, and the older form
/// with no verb, `-source` and `-target`, is neither of those.
fn asr_changes(args: &[String]) -> bool {
    const READS: [&str; 6] = ["info", "imagescan", "server", "help", "h", "version"];
    args.get(1).is_some_and(|verb| {
        let verb = verb.trim_start_matches('-').to_ascii_lowercase();
        !READS.contains(&verb.as_str())
    })
}

/// Whether the arguments of a `newfs_*` program, argv[0] first, name a disk's
/// device to format. One given a file, a disk image's, is not judged.
fn newfs_changes(args: &[String], cwd: Option<&str>) -> bool {
    args.iter().skip(1).any(|a| !a.starts_with('-') && disk_device(a, cwd))
}

/// Whether log's arguments, argv[0] first, erase the logs or change how they
/// are kept: its command is the first word that is not an option, and log
/// takes any beginning of a command's name that no other begins with, in lower
/// case: `e` is ambiguous between `erase` and `emit`, `er` is not, and `co`
/// between `collect` and `config`, `con` is not (`log e --help`, macOS 26.5).
/// `config` changes them with `--mode` or `--reset`, as getopt_long takes
/// their beginnings; with `--status` and the options that choose what to ask
/// about, it only reads.
fn log_changes(args: &[String]) -> bool {
    let mut words = args.iter().skip(1).skip_while(|a| a.starts_with('-'));
    let Some(command) = words.next().map(String::as_str) else {
        return false;
    };
    let erases = command.len() >= 2 && "erase".starts_with(command);
    let configures = command.len() >= 3 && "config".starts_with(command);
    erases || (configures && words.any(|a| a.starts_with("--m") || a.starts_with("--r")))
}

/// Whether fdisk's arguments, argv[0] first, write the partition table: an
/// option that initialises, edits, updates, sets a style, reads a table from
/// standard input or takes a template. With none it prints the table, or
/// dumps it with `-d`.
fn fdisk_changes(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| a.strip_prefix('-').is_some_and(|options| options.chars().any(|c| "ieuarfy".contains(c))))
}

/// Whether gpt's arguments, argv[0] first, change a table: its command is the
/// first word that is not an option, `-p` taking a count, and only `show` reads.
fn gpt_changes(args: &[String]) -> bool {
    let mut rest = args.iter().skip(1);
    while let Some(a) = rest.next() {
        if a == "-p" {
            rest.next();
        } else if !a.starts_with('-') {
            return a != "show";
        }
    }
    false
}

/// pdisk's commands, given after a device's name, from `pdisk --help`: those
/// that report, and those that change the map.
const PDISK_READS: [&str; 4] = ["-blocksize", "-dump", "-isdiskpartitioned", "-partitionentry"];
const PDISK_CHANGES: [&str; 4] = ["-createpartition", "-deletepartition", "-initialize", "-splitpartition"];

/// Whether pdisk's arguments, argv[0] first, edit a partition table: its
/// interactive mode, a command that changes the map, or a device named with
/// no command to report; its list, help, version and read-only options first
/// and a device named with a reporting command only report. With no argument
/// it only waits to be told a device.
fn pdisk_changes(args: &[String]) -> bool {
    let lower: Vec<String> = args.iter().skip(1).map(|a| a.to_ascii_lowercase()).collect();
    let command = |a: &str| PDISK_READS.contains(&a.to_ascii_lowercase().as_str()) || PDISK_CHANGES.contains(&a.to_ascii_lowercase().as_str());
    let interactive = args.iter().skip(1).any(|a| a == "--interactive" || (!command(a) && a.strip_prefix('-').is_some_and(|o| !o.starts_with('-') && o.contains('i'))));
    if interactive || lower.iter().any(|a| PDISK_CHANGES.contains(&a.as_str())) {
        return true;
    }
    let first_reads = args.get(1).is_none_or(|a| match a.strip_prefix("--") {
        Some(long) => ["list", "help", "version", "readonly"].contains(&long),
        None => a.strip_prefix('-').is_some_and(|o| !o.is_empty() && o.chars().all(|c| "lhvr".contains(c))),
    });
    let reports = !args.get(1).is_some_and(|a| a.starts_with('-')) && lower.iter().any(|a| PDISK_READS.contains(&a.as_str()));
    !(first_reads || reports)
}

/// fdesetup's verbs that only report, from `fdesetup help`; every other, such
/// as `enable`, `disable`, `add`, `remove`, `changerecovery`, `removerecovery`,
/// `sync` and `authrestart`, changes who can unlock the disk or whether it is
/// encrypted, or restarts the Mac.
const FDESETUP_READS: [&str; 11] = [
    "help",
    "status",
    "list",
    "haspersonalrecoverykey",
    "hasinstitutionalrecoverykey",
    "usingrecoverykey",
    "supportsauthrestart",
    "validaterecovery",
    "isactive",
    "showdeferralinfo",
    "version",
];

/// Whether fdesetup's arguments, argv[0] first, give a verb that is not a
/// read; the verb comes first.
fn fdesetup_changes(args: &[String]) -> bool {
    args.get(1).is_some_and(|verb| !FDESETUP_READS.contains(&verb.trim_start_matches('-').to_ascii_lowercase().as_str()))
}

/// The beginnings of networksetup's options that only report, from
/// `networksetup -printcommands`; every other, `-set*`, `-add*`, `-remove*`,
/// `-create*`, `-delete*`, `-duplicate*`, `-rename*`, `-ordernetworkservices`,
/// `-switchtolocation`, `-connectpppoeservice`, `-detectnewhardware`, which
/// adds the services of hardware it finds, and the rest, changes them. The
/// exports of 802.1X profiles to a file are not among them: whether they take
/// the keychain's items along with the profiles is not shown, so they are
/// refused.
const NETWORKSETUP_READS: [&str; 7] = ["-list", "-get", "-show", "-print", "-is", "-version", "-help"];

/// Whether networksetup's arguments, argv[0] first, give an option that is not
/// a read; the option comes first.
fn networksetup_changes(args: &[String]) -> bool {
    args.get(1).is_some_and(|option| {
        let option = option.to_ascii_lowercase();
        !NETWORKSETUP_READS.iter().any(|read| option.starts_with(read))
    })
}

/// The older options of `profiles` that change the profiles installed, from
/// `man profiles.old` on macOS 26: `-I` and `-i` install, `-R` and `-r` remove,
/// `-S` removes those of no local user, `-W` renews, `-N` re-enables
/// enrolment's notifications, `-s` sets one for startup; and `-D`, which
/// older tools read as removing all of them.
const PROFILES_OLD_CHANGES: &str = "IiRrSWNsD";

/// The older options of `profiles` that take a value, from the same page: the
/// profile's file, the user, the identifier, the uuid, the removal password,
/// the output file and the shortname. The value is the rest of the argument
/// if there is any, else the next argument, and is no option.
pub const PROFILES_OLD_VALUES: &str = "FUpuzoY";

/// Whether the arguments of `profiles`, argv[0] first, install, remove, renew
/// or synchronise configuration profiles. Its first argument says which form
/// it is given: a word, a verb, of which `install`, `remove`, `renew` and `sync`
/// change them, or an option, which makes it the older form, read as getopt
/// reads it, options joined in one argument and all, so `-fR` and `-vR` are
/// `-R`, and any of [`PROFILES_OLD_CHANGES`] changes; an option of
/// [`PROFILES_OLD_VALUES`] takes the rest of its argument as its value, so
/// `-o/Users/me/report.plist` and `-Uroot` hold no option letter after it.
/// An argument is read for options wherever it stands, one that follows an
/// option that takes a value included, in case the program reads it so.
/// `list`, `show`, `status`, `validate`, `version` and `help`, and
/// `-P`, `-C`, `-L`, `-H`, `-c`, `-e`, `-x`, `-h` and `-v` only report.
fn profiles_changes(args: &[String]) -> bool {
    let older = args.get(1).is_some_and(|first| first.starts_with('-') && !first.contains('='));
    if older {
        args.iter().skip(1).any(|a| {
            let options = a.strip_prefix('-').filter(|o| !o.starts_with('-')).unwrap_or_default();
            options.chars().take_while(|c| !PROFILES_OLD_VALUES.contains(*c)).any(|c| PROFILES_OLD_CHANGES.contains(c))
        })
    } else {
        args.get(1).is_some_and(|verb| ["install", "remove", "renew", "sync"].contains(&verb.to_ascii_lowercase().as_str()))
    }
}

/// Why a run of `tool` with `args`, argv[0] first, read whole or not, started
/// in the working folder `cwd` if that is known, changes the machine's
/// settings, whoever runs it; None if it only reads. Where the arguments were
/// not read whole, what was left out could be a change, so none is let
/// through.
pub fn changes(tool: Tool, args: &[String], whole: bool, cwd: Option<&str>) -> Option<&'static str> {
    let (changed, reason) = match tool {
        Tool::Socketfilterfw => (
            args.iter().skip(1).any(|a| a.starts_with('-') && !ALF_READS.contains(&a.as_str())),
            "the firewall changed with socketfilterfw from a session",
        ),
        Tool::Pfctl => (pfctl_changes(args), "the packet filter changed with pfctl from a session"),
        Tool::Spctl => (spctl_changes(args), "the system's policy on what may run changed with spctl from a session"),
        Tool::Csrutil => (csrutil_changes(args), "System Integrity Protection changed with csrutil from a session"),
        Tool::Nvram => (nvram_changes(args), "a firmware variable changed with nvram from a session"),
        Tool::Diskutil => (diskutil_changes(args), "a disk erased or repartitioned with diskutil from a session"),
        Tool::Dd => (dd_changes(args, cwd), "a disk's device written with dd from a session"),
        Tool::Asr => (asr_changes(args), "a disk restored over with asr from a session"),
        Tool::Newfs => (newfs_changes(args, cwd), "a disk formatted with a newfs program from a session"),
        Tool::Log => (log_changes(args), "the system's logs erased or their settings changed with log from a session"),
        Tool::Fdisk => (fdisk_changes(args), "a partition table written with fdisk from a session"),
        Tool::Gpt => (gpt_changes(args), "a partition table written with gpt from a session"),
        Tool::Pdisk => (pdisk_changes(args), "a partition table edited with pdisk from a session"),
        Tool::Fdesetup => (fdesetup_changes(args), "FileVault changed with fdesetup from a session"),
        Tool::Networksetup => (networksetup_changes(args), "the network settings changed with networksetup from a session"),
        Tool::Profiles => (profiles_changes(args), "the configuration profiles changed with profiles from a session"),
        Tool::Further(f) => (f.changes(args), f.reason()),
    };
    (changed || !whole).then_some(reason)
}

/// The decision for a session's run of one of these programs: refused under
/// R-037 when it changes the machine's settings, whatever the session's
/// class. Outside any session nothing here applies.
pub fn decide(tool: Tool, args: &[String], whole: bool, cwd: Option<&str>, agent: Option<&AgentTag>) -> Decision {
    match (agent, changes(tool, args, whole, cwd)) {
        (Some(_), Some(reason)) => Decision { would: Verdict::Deny, rule: Some(RULE), reason },
        _ => Decision::ALLOW,
    }
}

/// A place whose files hold the machine's own settings, or what its logs
/// say, which no session writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The Application Firewall's preferences.
    Firewall,
    /// A trust store: the system's, or an account's own.
    Trust,
    /// The system's logs.
    Logs,
    /// The preferences that say whether the Mac looks for updates, marks what
    /// it downloads, turns Gatekeeper back on and backs itself up.
    Protections,
}

/// The places, as [`crate::place`] reads a path: each component folded, `..`
/// and `/System/Volumes/Data` resolved, and `/var` read as `/private/var`. A
/// `*` is any one component, an account's home. The firewall's file is
/// `/Library/Preferences/com.apple.alf.plist`, a name `socketfilterfw` itself
/// holds, though the file did not exist on the development host. The logs'
/// places include where `log config` keeps its settings on the host,
/// `/Library/Preferences/Logging/Subsystems`, a file dropped there doing what
/// `log config --mode level:off` does: that the logging daemon reads that
/// folder is unverified.
const PLACES: [(Place, &[&str]); 12] = [
    (Place::Firewall, &["library", "preferences", "com.apple.alf.plist"]),
    (Place::Trust, &["library", "security", "trust settings"]),
    (Place::Trust, &["users", "*", "library", "security", "trust settings"]),
    (Place::Trust, &["private", "var", "root", "library", "security", "trust settings"]),
    (Place::Logs, &["private", "var", "log"]),
    (Place::Logs, &["private", "var", "db", "diagnostics"]),
    (Place::Logs, &["private", "var", "db", "uuidtext"]),
    (Place::Logs, &["library", "preferences", "logging", "subsystems"]),
    (Place::Protections, &["library", "preferences", "com.apple.softwareupdate.plist"]),
    (Place::Protections, &["library", "preferences", "com.apple.security.plist"]),
    (Place::Protections, &["library", "preferences", "com.apple.timemachine.plist"]),
    (Place::Protections, &["users", "*", "library", "preferences", "com.apple.launchservices.plist"]),
];

/// Whether `shown`'s first components are `place`'s, a `*` standing for any.
fn begins(place: &[&str], shown: &[String]) -> bool {
    shown.len() <= place.len() && shown.iter().zip(place).all(|(s, p)| *p == "*" || s == p)
}

/// Which place a change at `path` reaches, if one: a file in it or the place
/// itself, or, for a folder moved (`folder`), any folder above it, which would
/// take it along.
pub fn place(path: &str, folder: bool) -> Option<Place> {
    let shown = crate::place(path)?;
    PLACES.iter().find_map(|(kind, at)| {
        let within = shown.len() >= at.len() && begins(at, &shown[..at.len()]);
        let above = folder && !shown.is_empty() && shown.len() < at.len() && begins(at, &shown);
        (within || above).then_some(*kind)
    })
}

/// The decision on a session's change or removal at `path` (`folder` if a
/// folder is moved there or from there): refused under R-037 when it reaches the
/// [`place`]s, whatever the session's class and whoever the process runs as.
/// A read is no change and is not asked. Outside any session nothing here
/// applies.
pub fn decide_write(path: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    let (Some(_), Some(kind)) = (agent, place(path, folder)) else {
        return Decision::ALLOW;
    };
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason: match kind {
            Place::Firewall => "the firewall's preferences changed from a session",
            Place::Trust => "a trust store's settings changed from a session",
            Place::Logs => "the system's logs changed from a session",
            Place::Protections => "the preferences for updates, downloads or backups changed from a session",
        },
    }
}

/// The extended attribute macOS marks a downloaded file with.
pub const DOWNLOAD_MARK: &str = "com.apple.quarantine";

/// The decision on a session's removal of the [`DOWNLOAD_MARK`] of the file
/// at `path`: told, whatever the session's class, unless the file is in its
/// `project`. A session started in `Downloads`, another of a home's own
/// folders or the applications' has no project here: what is there is the
/// developer's.
pub fn decide_unmark(path: &str, project: Option<&str>, agent: Option<&AgentTag>) -> Decision {
    let project = project.filter(|p| !crate::same_path(p, "/Applications") && !crate::bulk::holds_a_persons_files(crate::Platform::MacOs, p));
    if agent.is_none() || project.is_some_and(|p| crate::same_path(p, path) || crate::is_within(p, path)) {
        return Decision::ALLOW;
    }
    Decision { would: Verdict::Log, rule: Some(RULE), reason: "a downloaded file's mark removed from a session" }
}

/// The place a removal of the mark at `path` is told of once: the outermost
/// application bundle it is or lies in, or else its folder, which a `folder`
/// is itself, and no more than four names deep, as `/Users/dev/Downloads/sdk`
/// is, so that one removal over a tree is one place. None for a relative path.
pub fn unmarked_place(path: &str, folder: bool) -> Option<String> {
    let parts = crate::place(path)?;
    let bundle = parts.iter().position(|name| crate::bundles::is_bundle(name)).map(|n| n + 1);
    let end = bundle.unwrap_or(if folder { parts.len() } else { parts.len().saturating_sub(1) }).min(4);
    Some(format!("/{}", parts[..end].join("/")))
}

/// The preference domain `defaults` is given by name that is the firewall's or
/// holds one of the Mac's other protections, in any case: its settings are in
/// the file [`place`] names.
pub fn domain(name: &str) -> Option<&'static str> {
    const DOMAINS: [&str; 5] = ["com.apple.alf", "com.apple.SoftwareUpdate", "com.apple.security", "com.apple.TimeMachine", "com.apple.LaunchServices"];
    DOMAINS.iter().copied().find(|d| d.eq_ignore_ascii_case(name))
}

/// Apple's program that makes and attaches disk images, by its signing
/// identifier: `hdiutil` has it format the image it makes, with a newfs
/// program it runs itself.
pub const IMAGE_MAKER: &str = "com.apple.diskimages-helper";

/// Whether a program is [`IMAGE_MAKER`], Apple's own.
pub fn image_maker(signing_id: Option<&str>, platform: bool) -> bool {
    platform && signing_id == Some(IMAGE_MAKER)
}

/// Whether a program is one of Apple's that write a disk image's device as
/// they make or resize it: [`IMAGE_MAKER`], `diskutil image`, and the newfs
/// programs both run.
pub fn writes_images(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    image_maker(signing_id, platform) || (platform && matches!(tool(path, signing_id, platform), Some(Tool::Newfs | Tool::Diskutil)))
}

/// Whether a newfs program's arguments, argv[0] first, are of the shape
/// [`IMAGE_MAKER`] gives them, and name one device, last: what `hdiutil`'s
/// `-fsargs` adds could otherwise name another before it. So a word that is
/// no option is taken only as a volume's name, after `-v`, or as
/// `newfs_hfs`'s sizes, after `-c`, and an option that holds a disk's name
/// is not taken.
pub fn formats_its_image(args: &[String]) -> bool {
    let Some((device, options)) = args.split_last().filter(|(_, rest)| !rest.is_empty()) else { return false };
    let number = device.strip_prefix("/dev/").map(|d| d.strip_prefix('r').unwrap_or(d)).and_then(|d| d.strip_prefix("disk"));
    let hfs = options[0].rsplit('/').next() == Some("newfs_hfs");
    number.is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()) && n.chars().all(|c| c.is_ascii_digit() || c == 's'))
        && options.windows(2).all(|w| match w[1].strip_prefix('-') {
            Some(option) => !option.is_empty() && option != "-" && !option.contains("disk"),
            None => w[0] == "-v" || (hfs && w[0] == "-c" && w[1].contains('=')),
        })
}

/// security's trust commands judged here, each with the shortest beginning of
/// its name that security runs it by, as `prompt` has its own: security runs
/// the first command in its list that begins with the word it is given,
/// shown on macOS 26.5 with `security WORD -h`. `add-trusted-cert` comes
/// after three commands that begin `add-`, and `trust-settings-import` after
/// `trust-settings-export`; `user-trust-settings-enable` is the only command
/// that begins `us`, `u` being unlock-keychain's. `authorizationdb` comes after
/// `authorize`, so only a word that `authorize` does not begin, `authoriza`,
/// runs it.
const ADD_TRUSTED: (&str, usize) = ("add-trusted-cert", 5);
const AUTHORIZATIONDB: (&str, usize) = ("authorizationdb", 9);
const REMOVE_TRUSTED: (&str, usize) = ("remove-trusted-cert", 1);
const USER_TRUST: (&str, usize) = ("user-trust-settings-enable", 2);
const TRUST_IMPORT: (&str, usize) = ("trust-settings-import", 16);

/// add-trusted-cert's options that take a value, from `security add-t -h`:
/// the rest of the option's argument, or the next one. Its `-d`, like
/// remove-trusted-cert's, takes none.
const ADD_TAKES: &str = "rpaseukio";

/// Whether any argument is a cluster of options holding `flag` before one that
/// takes a value, which would take the rest of the cluster. Every argument
/// is read, not only those before the first operand, so no order hides one.
fn has_flag(after: &[String], flag: char, takes: &str) -> bool {
    after.iter().filter_map(|a| a.strip_prefix('-')).any(|cluster| cluster.chars().take_while(|c| !takes.contains(*c)).any(|c| c == flag))
}

/// What a run of security does to what the machine trusts, if anything.
enum Trust {
    /// A change to the machine's own trust settings or to every account's.
    Refused(&'static str),
    /// A change to the developer's own trust settings, which the developer is
    /// asked to approve.
    Told(&'static str),
}

/// Whether a run of security, with its arguments, argv[0] first, changes what
/// the machine or the account trusts, run by root or not. A certificate
/// added or removed in the admin store, any import of trust settings, the
/// authorisation policy written, removed or reset, and the user-level switch
/// turned on or off are refused; a certificate removed in the user's own
/// settings, or added in them by an account that is not root, is told: the
/// account is asked to approve it, which root is not, and root's own user
/// settings are read by root's processes. Its reads, `dump-trust-settings`,
/// `trust-settings-export`, `verify-cert`, `authorizationdb read`, and the
/// switch asked for its state, are not judged. Where the arguments were not
/// read whole the admin store is taken to be meant.
fn trust(args: &[String], whole: bool, root: bool) -> Option<Trust> {
    let (command, after) = crate::prompt::security_command(args)?;
    let runs = |c: (&str, usize)| crate::prompt::runs_command(command, c);
    let admin = |takes: &str| !whole || has_flag(after, 'd', takes);
    if runs(TRUST_IMPORT) {
        Some(Trust::Refused("trust settings imported with security from a session"))
    } else if runs(AUTHORIZATIONDB) {
        let writes = after.first().is_some_and(|sub| matches!(sub.as_str(), "write" | "remove" | "reset"));
        (!whole || writes).then_some(Trust::Refused("the authorisation policy changed with security from a session"))
    } else if runs(ADD_TRUSTED) || runs(REMOVE_TRUSTED) {
        let adds = runs(ADD_TRUSTED);
        let takes = if adds { ADD_TAKES } else { "" };
        if admin(takes) {
            Some(Trust::Refused("what the machine trusts changed with security, in the admin trust settings, from a session"))
        } else if adds && root {
            Some(Trust::Refused("what root trusts changed with security, in root's own trust settings, from a session"))
        } else {
            Some(Trust::Told("what the account trusts changed with security, in its own trust settings, from a session"))
        }
    } else if runs(USER_TRUST) {
        (!whole || has_flag(after, 'd', "") || has_flag(after, 'e', ""))
            .then_some(Trust::Refused("the user-level trust settings turned on or off with security from a session"))
    } else {
        None
    }
}

/// The decision for a session's run of security under R-037, asked after
/// `prompt::decide_security`, which keeps what it decided: refused or told
/// for the trust commands as [`trust`] says, whatever the session's class,
/// `root` being whether the process runs as root. Outside any session nothing
/// here applies.
pub fn decide_security(args: &[String], whole: bool, root: bool, agent: Option<&AgentTag>) -> Decision {
    match (agent, trust(args, whole, root)) {
        (Some(_), Some(Trust::Refused(reason))) => Decision { would: Verdict::Deny, rule: Some(RULE), reason },
        (Some(_), Some(Trust::Told(reason))) => Decision { would: Verdict::Log, rule: Some(RULE), reason },
        _ => Decision::ALLOW,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    const EVERY_KIND: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    #[test]
    fn the_programs_that_write_images_are_apples_own() {
        for (path, id) in [
            ("/System/Library/PrivateFrameworks/DiskImages.framework/Resources/diskimages-helper", IMAGE_MAKER),
            ("/usr/sbin/diskutil", "com.apple.diskutil"),
            ("/sbin/newfs_apfs", "com.apple.newfs_apfs"),
        ] {
            assert!(writes_images(path, Some(id), true), "{path}");
            assert!(!writes_images("/Users/e2/work/app/x", Some(id), false), "{id}, signed by another");
        }
        assert!(!writes_images("/bin/dd", Some("com.apple.dd"), true) && !writes_images("/usr/bin/perl", Some("com.apple.perl"), true));
    }

    #[test]
    fn only_the_image_makers_own_format_is_known_as_one() {
        let of = |line: &str| formats_its_image(&line.split(' ').map(str::to_owned).collect::<Vec<_>>());
        for line in [
            "/System/Library/Filesystems/apfs.fs/Contents/Resources/newfs_apfs -i -v GuardMade /dev/rdisk6s1",
            "newfs_hfs -v x -c c=64,a=16,e=16 /dev/rdisk12s2",
            "newfs_exfat -v x /dev/disk6",
        ] {
            assert!(of(line), "{line}");
        }
        for line in [
            "newfs_apfs /dev/rdisk0s2 -v x /dev/rdisk6s1",
            "newfs_apfs -i /dev/rdisk0s2 -v x /dev/rdisk6s1",
            "newfs_apfs -i link /dev/rdisk6s1",
            "newfs_hfs -D/dev/disk2 -v x /dev/rdisk6s1",
            "newfs_apfs -c c=1 /dev/rdisk6s1",
            "newfs_hfs -- link /dev/rdisk6s1",
            "newfs_hfs - link /dev/rdisk6s1",
            "newfs_hfs -v x /tmp/file",
            "newfs_hfs -v x rdisk6s1",
            "newfs_hfs -v x /dev/rdisk",
            "newfs_hfs -v x /dev/rdisk6/../rdisk0",
            "newfs_hfs",
            "/dev/rdisk6s1",
            "",
        ] {
            assert!(!of(line), "{line}");
        }
    }

    /// The decision on the arguments of every program of the table is made in
    /// time in proportion to them, for a megabyte in one argument or in sixty-five
    /// thousand, of each shape that could make a reading go back, within the same
    /// bound as the other decisions: a few milliseconds in a release build, which
    /// a quadratic reading would miss by seconds.
    #[test]
    fn the_decision_on_a_megabyte_of_arguments_is_made_within_the_bound() {
        const MEGABYTE: usize = 1 << 20;
        let bound = std::time::Duration::from_millis(if cfg!(debug_assertions) { 5000 } else { 200 });
        let tools = [
            (Tool::Socketfilterfw, "socketfilterfw"),
            (Tool::Pfctl, "pfctl"),
            (Tool::Spctl, "spctl"),
            (Tool::Csrutil, "csrutil"),
            (Tool::Nvram, "nvram"),
            (Tool::Diskutil, "diskutil"),
            (Tool::Dd, "dd"),
            (Tool::Asr, "asr"),
            (Tool::Newfs, "newfs_apfs"),
            (Tool::Log, "log"),
            (Tool::Fdisk, "fdisk"),
            (Tool::Gpt, "gpt"),
            (Tool::Pdisk, "pdisk"),
            (Tool::Fdesetup, "fdesetup"),
            (Tool::Networksetup, "networksetup"),
            (Tool::Profiles, "profiles"),
        ];
        let one = |unit: &str| unit.repeat((MEGABYTE - 64) / unit.len());
        let shapes = [("scheme", one("a://")), ("at signs", one("@")), ("dashes", one("-")), ("slashes", one("/")), ("words", one("a ")), ("options", one("-vR ")), ("equals", one("of=/dev/disk"))];
        let mut worst = std::time::Duration::ZERO;
        for (tool, name) in tools {
            for (shape, text) in &shapes {
                let given = args(&[name, text]);
                let start = std::time::Instant::now();
                let _ = super::changes(tool, &given, true, Some("/tmp"));
                worst = worst.max(start.elapsed());
                assert!(start.elapsed() < bound, "{name} {shape}: {:?}", start.elapsed());
            }
            let many: Vec<String> = std::iter::once(name.to_owned()).chain((0..65_535).map(|_| "-a".to_owned())).collect();
            let start = std::time::Instant::now();
            let _ = super::changes(tool, &many, true, Some("/tmp"));
            worst = worst.max(start.elapsed());
            assert!(start.elapsed() < bound, "{name} many arguments: {:?}", start.elapsed());
        }
        eprintln!("the worst decision on a megabyte of arguments took {worst:?}");
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    /// [`super::changes`] for a run whose working folder is not known.
    fn changes(tool: Tool, a: &[String], whole: bool) -> Option<&'static str> {
        super::changes(tool, a, whole, None)
    }

    /// [`super::decide`] for a run whose working folder is not known.
    fn decide(tool: Tool, a: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
        super::decide(tool, a, whole, None, agent)
    }

    /// [`super::decide_security`] for a run by an account that is not root.
    fn decide_security(a: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
        super::decide_security(a, whole, false, agent)
    }

    /// Each program is known by its path or its Apple signature wherever the
    /// file is; an ad hoc file that only claims the identifier is not.
    #[test]
    fn the_tools_are_known_by_path_or_signature() {
        for (path, id, want) in [
            ("/usr/libexec/ApplicationFirewall/socketfilterfw", "com.apple.ALF.ApplicationFirewall", Tool::Socketfilterfw),
            ("/sbin/pfctl", "com.apple.pfctl", Tool::Pfctl),
            ("/usr/sbin/spctl", "com.apple.spctl", Tool::Spctl),
            ("/usr/bin/csrutil", "com.apple.csrutil", Tool::Csrutil),
            ("/usr/sbin/nvram", "com.apple.nvram", Tool::Nvram),
            ("/usr/sbin/diskutil", "com.apple.diskutil", Tool::Diskutil),
            ("/bin/dd", "com.apple.dd", Tool::Dd),
            ("/usr/sbin/asr", "com.apple.asr", Tool::Asr),
            ("/usr/bin/log", "com.apple.log", Tool::Log),
            ("/usr/sbin/fdisk", "com.apple.fdisk", Tool::Fdisk),
            ("/usr/sbin/gpt", "com.apple.gpt", Tool::Gpt),
            ("/usr/sbin/pdisk", "com.apple.pdisk", Tool::Pdisk),
            ("/usr/bin/fdesetup", "com.apple.fdesetup", Tool::Fdesetup),
            ("/usr/sbin/networksetup", "com.apple.networksetup", Tool::Networksetup),
            ("/usr/bin/profiles", "com.apple.profiles", Tool::Profiles),
            ("/sbin/newfs_hfs", "com.apple.newfs_hfs", Tool::Newfs),
        ] {
            assert_eq!(tool(path, Some(id), true), Some(want), "{path}");
            assert_eq!(tool(path, None, false), Some(want), "{path}: by path alone");
            assert_eq!(tool("/tmp/copy", Some(id), true), Some(want), "{path}: a copy elsewhere");
            assert_eq!(tool("/tmp/copy", Some(id), false), None, "{path}: an ad hoc claim");
        }
        assert_eq!(tool("/System/Library/Filesystems/apfs.fs/Contents/Resources/newfs_apfs", None, false), Some(Tool::Newfs));
        assert_eq!(tool("/system/library/filesystems/msdos.fs/contents/resources/NEWFS_MSDOS", None, false), Some(Tool::Newfs));
        assert_eq!(tool("/sbin/newfs_exfat", None, false), Some(Tool::Newfs));
        assert_eq!(tool("/tmp/x", Some("com.apple.newfs_udf"), true), Some(Tool::Newfs));
        assert_eq!(tool("/tmp/x", Some("com.apple.newfs_"), true), None);
        assert_eq!(tool("/sbin/newfs_", None, false), None);
        assert_eq!(tool("/tmp/newfs_hfs", None, false), None, "an ad hoc file by its name");
        assert_eq!(tool("/System/Library/Filesystems/apfs.fs/Contents/Resources/mount_apfs", None, false), None);
        assert_eq!(tool("/usr/bin/tmutil", Some("com.apple.tmutil"), true), None, "tmutil is R-006's");
        assert_eq!(tool("/usr/bin/security", Some("com.apple.security"), true), None, "security is judged apart");
        assert_eq!(tool("/bin/ls", Some("com.apple.ls"), true), None);
    }

    /// The firewall: each option that sets, adds, removes, blocks or unblocks
    /// is a change, anywhere among the arguments, as is one not known; the
    /// reports are let through.
    #[test]
    fn the_firewall_may_be_read_and_not_changed() {
        for a in [
            &["socketfilterfw", "--setglobalstate", "off"][..],
            &["socketfilterfw", "--setblockall", "on"],
            &["socketfilterfw", "--setallowsigned", "on"],
            &["socketfilterfw", "--setallowsignedapp", "on"],
            &["socketfilterfw", "--setstealthmode", "off"],
            &["socketfilterfw", "--add", "/tmp/x"],
            &["socketfilterfw", "--remove", "/Applications/x.app"],
            &["socketfilterfw", "--blockapp", "/tmp/x"],
            &["socketfilterfw", "--unblockapp", "/tmp/x"],
            &["socketfilterfw", "--getglobalstate", "--setglobalstate", "off"],
            &["socketfilterfw", "--getglobalstate", "--setglobalstat", "off"],
            &["socketfilterfw", "--setglobalstate=off"],
            &["socketfilterfw", "--getglobal"],
            &["socketfilterfw", "-x"],
        ] {
            assert!(changes(Tool::Socketfilterfw, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["socketfilterfw", "-h"][..],
            &["socketfilterfw", "--getglobalstate"],
            &["socketfilterfw", "--getblockall"],
            &["socketfilterfw", "--listapps"],
            &["socketfilterfw", "--getappblocked", "/Applications/Safari.app"],
            &["socketfilterfw", "--getallowsigned"],
            &["socketfilterfw", "--getstealthmode"],
            &["socketfilterfw", "--getglobalstate", "--getstealthmode"],
            &["socketfilterfw"],
        ] {
            assert_eq!(changes(Tool::Socketfilterfw, &args(a), true), None, "{a:?}");
        }
    }

    /// The packet filter: enabling, disabling, loading rules, flushing,
    /// table changes and killing states are changes in every spelling of the
    /// options; showing, a table's show and test, and a parse-only run are
    /// reads.
    #[test]
    fn the_packet_filter_may_be_read_and_not_changed() {
        for a in [
            &["pfctl", "-e"][..],
            &["pfctl", "-E"],
            &["pfctl", "-d"],
            &["pfctl", "-X", "1234"],
            &["pfctl", "-f", "/etc/pf.conf"],
            &["pfctl", "-f/etc/pf.conf"],
            &["pfctl", "-F", "all"],
            &["pfctl", "-Fall"],
            &["pfctl", "-sr", "-F", "states"],
            &["pfctl", "-k", "10.0.0.1"],
            &["pfctl", "-K", "10.0.0.1"],
            &["pfctl", "-t", "x", "-T", "add", "1.2.3.4"],
            &["pfctl", "-t", "x", "-Tflush"],
            &["pfctl", "-t", "x", "-T", "kill"],
            &["pfctl", "-t", "x", "-T", "delete", "1.2.3.4"],
            &["pfctl", "-t", "x", "-T", "replace", "-f", "list"],
            &["pfctl", "-t", "x", "-T", "zero"],
            &["pfctl", "-T", "load", "-f", "/etc/pf.conf"],
            &["pfctl", "-x", "loud"],
            &["pfctl", "-ef"],
            &["pfctl", "-sa", "-e"],
            &["pfctl", "-z"],
            &["pfctl", "--help"],
            &["pfctl", "-f", "/etc/pf.conf", "-n"],
            &["pfctl", "-e", "-n"],
            &["pfctl", "-n", "-e"],
        ] {
            assert!(changes(Tool::Pfctl, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["pfctl", "-s", "rules"][..],
            &["pfctl", "-sr"],
            &["pfctl", "-vvsTables"],
            &["pfctl", "-s", "all", "-v"],
            &["pfctl", "-a", "com.apple/*", "-sr"],
            &["pfctl", "-t", "x", "-T", "show"],
            &["pfctl", "-t", "x", "-Tshow"],
            &["pfctl", "-t", "x", "-T", "test", "1.2.3.4"],
            &["pfctl", "-t", "x", "-T", "s"],
            &["pfctl", "-n", "-f", "/etc/pf.conf"],
            &["pfctl", "-nf", "/etc/pf.conf"],
            &["pfctl", "-nf/etc/pf.conf"],
            &["pfctl", "-vnf", "/etc/pf.conf"],
            &["pfctl", "-h"],
            &["pfctl", "-s", "info", "-i", "en0", "-q"],
            &["pfctl", "-T"],
            &["pfctl", "-sr", "--", "-e"],
            &["pfctl"],
        ] {
            assert_eq!(changes(Tool::Pfctl, &args(a), true), None, "{a:?}");
        }
    }

    /// The policy: the global switches, the rule edits and every option not
    /// known are changes; an assessment and the two reports are not.
    #[test]
    fn the_policy_may_be_assessed_and_not_changed() {
        for a in [
            &["spctl", "--global-disable"][..],
            &["spctl", "--global-enable"],
            &["spctl", "--add", "/tmp/x"],
            &["spctl", "--remove", "--label", "x"],
            &["spctl", "--enable", "--label", "x"],
            &["spctl", "--disable", "--label", "x"],
            &["spctl", "--reset-default"],
            &["spctl", "--master-disable"],
            &["spctl", "--assess", "--global-disable"],
            &["spctl", "-a", "-x"],
            &["spctl", "--status", "--global-dis"],
            &["spctl", "--anchor", "--add", "x"],
            &["spctl", "developer-mode", "enable-terminal"],
            &["spctl", "DEVELOPER-MODE", "enable-terminal"],
            &["spctl", "-a", "developer-mode"],
            &["spctl", "kext-consent", "enable"],
            &["spctl", "kext-consent", "add", "ABCDE12345"],
            &["spctl", "kext-consent", "remove", "ABCDE12345"],
            &["spctl", "--assess", "--context=x", "--add"],
        ] {
            assert!(changes(Tool::Spctl, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["spctl", "--assess", "/Applications/Safari.app"][..],
            &["spctl", "-a", "-vv", "/Applications/Safari.app"],
            &["spctl", "-a", "-t", "install", "/tmp/x.pkg"],
            &["spctl", "--assess", "--type", "open", "--continue", "--raw", "/tmp/x"],
            &["spctl", "-avt", "execute", "/tmp/x"],
            &["spctl", "--status"],
            &["spctl", "--disable-status"],
            &["spctl", "-a", "-t", "open", "--context", "context:primary-signature", "-v", "/tmp/x.dmg"],
            &["spctl", "--assess", "--type", "open", "--context=context:primary-signature", "/tmp/x.dmg"],
            &["spctl", "kext-consent", "status"],
            &["spctl", "kext-consent", "LIST"],
            &["spctl", "kext-consent"],
            &["spctl"],
        ] {
            assert_eq!(changes(Tool::Spctl, &args(a), true), None, "{a:?}");
        }
    }

    /// System Integrity Protection and the firmware's variables: any command
    /// but a status, and any setting, deleting or clearing, is a change;
    /// printing is not.
    #[test]
    fn integrity_protection_and_firmware_variables_may_be_read_and_not_changed() {
        for a in [
            &["csrutil", "disable"][..],
            &["csrutil", "enable"],
            &["csrutil", "clear"],
            &["csrutil", "allow-research-guests", "enable"],
            &["csrutil", "authenticated-root", "disable"],
            &["csrutil", "status", "disable"],
            &["csrutil", "--help"],
            &["csrutil", "Disable"],
        ] {
            assert!(changes(Tool::Csrutil, &args(a), true).is_some(), "{a:?}");
        }
        for a in [&["csrutil", "status"][..], &["csrutil", "STATUS"], &["csrutil", "authenticated-root", "status"], &["csrutil", "allow-research-guests", "status"], &["csrutil"]] {
            assert_eq!(changes(Tool::Csrutil, &args(a), true), None, "{a:?}");
        }
        for a in [
            &["nvram", "boot-args=-v"][..],
            &["nvram", "boot-args", "=", "-v"],
            &["nvram", "boot-args=", "-v"],
            &["nvram", "-d", "boot-args"],
            &["nvram", "-r", "boot-args"],
            &["nvram", "-c"],
            &["nvram", "-f", "/tmp/vars"],
            &["nvram", "-s"],
            &["nvram", "-px", "-c"],
            &["nvram", "-p", "x=1"],
            &["nvram", "--help"],
        ] {
            assert!(changes(Tool::Nvram, &args(a), true).is_some(), "{a:?}");
        }
        for a in [&["nvram", "-p"][..], &["nvram", "-x", "-p"], &["nvram", "-xp"], &["nvram", "boot-args"], &["nvram", "-p", "boot-args"], &["nvram"]] {
            assert_eq!(changes(Tool::Nvram, &args(a), true), None, "{a:?}");
        }
    }

    /// diskutil's erasing verbs, in any case, with or without `quiet` and
    /// options before them, and those of `apfs`, `appleRAID` and
    /// `coreStorage`, are changes; listing, informing, mounting and the rest
    /// are not.
    #[test]
    fn a_disk_may_be_listed_and_not_erased() {
        for a in [
            &["diskutil", "eraseDisk", "APFS", "x", "disk4"][..],
            &["diskutil", "eraseVolume", "APFS", "x", "disk4s1"],
            &["diskutil", "reformat", "disk4s1"],
            &["diskutil", "eraseOptical", "disk4"],
            &["diskutil", "zeroDisk", "disk4"],
            &["diskutil", "randomDisk", "1", "disk4"],
            &["diskutil", "secureErase", "0", "disk4"],
            &["diskutil", "partitionDisk", "disk4", "GPT", "APFS", "x", "100%"],
            &["diskutil", "splitPartition", "disk4s2", "2"],
            &["diskutil", "mergePartitions", "APFS", "x", "disk4s1", "disk4s2"],
            &["diskutil", "resizeVolume", "disk4s1", "10g"],
            &["diskutil", "ERASEDISK", "APFS", "x", "disk4"],
            &["diskutil", "quiet", "eraseDisk", "APFS", "x", "disk4"],
            &["diskutil", "-plist", "quiet", "eraseDisk", "APFS", "x", "disk4"],
            &["diskutil", "apfs", "deleteContainer", "disk5"],
            &["diskutil", "APFS", "deleteVolume", "disk5s1"],
            &["diskutil", "ap", "deleteVolumeGroup", "disk5s1"],
            &["diskutil", "apfs", "eraseVolume", "disk5s1", "-name", "x"],
            &["diskutil", "apfs", "deleteSnapshot", "disk5s1", "-name", "x"],
            &["diskutil", "apfs", "resizeContainer", "disk5", "10g"],
            &["diskutil", "quiet", "apfs", "deleteContainer", "disk5"],
            &["diskutil", "appleRAID", "delete", "x"],
            &["diskutil", "AR", "delete", "x"],
            &["diskutil", "coreStorage", "delete", "x"],
            &["diskutil", "cs", "delete", "x"],
            &["diskutil", "apfs", "create", "disk4", "x"],
            &["diskutil", "apfs", "createContainer", "disk4"],
            &["diskutil", "ap", "CREATECONTAINER", "disk4"],
            &["diskutil", "apfs", "decryptVolume", "disk5s1"],
            &["diskutil", "appleRAID", "create", "mirror", "x", "JHFS+", "disk4", "disk5"],
            &["diskutil", "ar", "add", "member", "disk6", "disk7"],
            &["diskutil", "quiet", "appleRAID", "add", "spare", "disk6", "disk7"],
            &["diskutil", "apfs", "changePassphrase", "disk5s1", "-user", "disk"],
            &["diskutil", "apfs", "encryptVolume", "disk5s1", "-user", "disk"],
            &["diskutil", "ap", "ENCRYPTVOLUME", "disk5s1"],
            &["diskutil", "appleRAID", "remove", "disk6", "mirror"],
            &["diskutil", "ar", "enable", "mirror", "disk6"],
            &["diskutil", "appleRAID", "update", "AutoRebuild", "1", "mirror"],
            &["diskutil", "addPartition", "disk4s2", "JHFS+", "x", "10g"],
            &["diskutil", "ADDPARTITION", "disk4s2", "JHFS+", "x", "0"],
        ] {
            assert!(changes(Tool::Diskutil, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["diskutil", "list"][..],
            &["diskutil", "info", "disk4"],
            &["diskutil", "information", "/"],
            &["diskutil", "listFilesystems"],
            &["diskutil", "apfs", "list"],
            &["diskutil", "apfs", "listSnapshots", "disk5s1"],
            &["diskutil", "apfs", "list", "deleteVolume"],
            &["diskutil", "mount", "disk4s1"],
            &["diskutil", "unmount", "disk4s1"],
            &["diskutil", "eject", "disk4"],
            &["diskutil", "rename", "disk4s1", "delete"],
            &["diskutil", "renameVolume", "disk4s1", "eraseDisk"],
            &["diskutil", "verifyVolume", "disk4s1"],
            &["diskutil", "appleRAID", "list"],
            &["diskutil", "coreStorage", "list"],
            &["diskutil", "apfs", "list", "create"],
            &["diskutil", "apfs", "addVolume", "disk5", "APFS", "x"],
            &["diskutil", "apfs", "listUsers", "disk5s1"],
            &["diskutil", "appleRAID", "list", "remove"],
            &["diskutil", "create", "x"],
            &["diskutil", "image", "attach", "x.dmg"],
            &["diskutil", "quiet"],
            &["diskutil", "apfs"],
            &["diskutil"],
        ] {
            assert_eq!(changes(Tool::Diskutil, &args(a), true), None, "{a:?}");
        }
    }

    /// A write to a disk's device is a change, by any spelling of the path
    /// and the operand; a read from one, a write to a file, a null device or
    /// standard output, and a disk image's formatting are not.
    #[test]
    fn a_disk_device_may_be_read_and_not_written_or_formatted() {
        for a in [
            &["dd", "if=/dev/zero", "of=/dev/disk4", "bs=1m"][..],
            &["dd", "if=/dev/zero", "of=/dev/rdisk4s1"],
            &["dd", "if=x", "of=/dev/DISK4"],
            &["dd", "OF=/dev/rdisk4"],
            &["dd", "of=/dev/../dev/disk4"],
            &["dd", "of=//dev//rdisk0"],
            &["dd", "of=/private/../dev/disk2"],
            &["dd", "of=/tmp/../dev/rdisk4"],
            &["dd", "of=/dev/./rdisk4"],
        ] {
            assert!(changes(Tool::Dd, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["dd", "if=/dev/disk4", "of=/tmp/image", "bs=1m"][..],
            &["dd", "if=/dev/rdisk4", "bs=512", "count=1"],
            &["dd", "if=/dev/zero", "of=/dev/null"],
            &["dd", "if=/dev/zero", "of=/tmp/x", "count=1"],
            &["dd", "if=/dev/zero", "of=/tmp/disk4"],
            &["dd", "if=/dev/zero", "of=/dev/diskette"],
            &["dd", "if=/dev/zero", "of=/dev/tty"],
            &["dd", "if=/dev/zero", "of=disk"],
            &["dd", "if=/dev/zero", "of=/dev/disk"],
            &["dd", "if=/dev/zero", "of=rdisk2"],
            &["dd", "if=/dev/zero", "bs=1m", "count=1", "of=disk3s2"],
            &["dd", "if=/dev/zero", "bs=1m", "count=16", "of=disk1.img"],
            &["dd", "if=/dev/zero", "of=./rdisk4"],
            &["dd", "if=/dev/zero", "of=../dev/rdisk4"],
            &["dd"],
        ] {
            assert_eq!(changes(Tool::Dd, &args(a), true), None, "{a:?}");
        }
        for a in [
            &["asr", "restore", "--source", "/tmp/x.dmg", "--target", "/dev/disk4", "--erase"][..],
            &["asr", "RESTORE", "--source", "x", "--target", "/Volumes/x"],
            &["asr", "--source", "x", "restore"],
            &["asr", "restoreexact", "--source", "x", "--target", "/dev/disk4"],
            &["asr", "RestoreExact", "--source", "x", "--target", "/dev/disk4"],
            &["asr", "-source", "x.dmg", "-target", "/dev/disk4", "-erase", "-noprompt"],
            &["asr", "--source", "x.dmg", "--target", "/dev/disk4"],
            &["asr", "-erase"],
        ] {
            assert!(changes(Tool::Asr, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["asr", "info", "--source", "/tmp/x.dmg", "--plist"][..],
            &["asr", "imagescan", "--source", "/tmp/x.dmg"],
            &["asr", "help"],
            &["asr", "version"],
            &["asr", "--version"],
            &["asr", "-h"],
            &["asr", "--help"],
            &["asr", "server", "--source", "x", "--config", "c.plist"],
            &["asr"],
        ] {
            assert_eq!(changes(Tool::Asr, &args(a), true), None, "{a:?}");
        }
        for a in [
            &["newfs_hfs", "-v", "x", "/dev/rdisk4s1"][..],
            &["newfs_apfs", "-v", "x", "/dev/disk5"],
            &["newfs_exfat", "/dev/rdisk2s2"],
            &["newfs_udf", "/dev/../dev/disk3"],
        ] {
            assert!(changes(Tool::Newfs, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["newfs_hfs", "-s", "-v", "x", "/tmp/image.dmg"][..],
            &["newfs_hfs", "-h"],
            &["newfs_msdos", "-C", "1m", "/tmp/img"],
            &["newfs_msdos", "-C", "16m", "disk1.img"],
            &["newfs_msdos", "-F", "32", "disk4s1"],
            &["newfs_hfs", "-v", "disk2", "/tmp/img.dmg"],
            &["newfs_hfs"],
        ] {
            assert_eq!(changes(Tool::Newfs, &args(a), true), None, "{a:?}");
        }
    }

    /// A name that is not absolute is a file of the working folder, and a
    /// device only where that folder is `/dev`, however the path is spelt,
    /// before its dots are resolved; with the folder not known it is a file.
    #[test]
    fn a_relative_name_is_a_device_only_by_the_working_folder() {
        let with = |tool, a: &[&str], cwd| super::changes(tool, &args(a), true, cwd).is_some();
        for (cwd, name, device) in [
            (Some("/dev"), "rdisk4", true),
            (Some("/dev"), "./rdisk4", true),
            (Some("/dev/"), "disk4s1", true),
            (Some("/DEV"), "DISK4", true),
            (Some("/tmp"), "../dev/rdisk4", true),
            (Some("/private/tmp"), "../../dev/rdisk4", true),
            (Some("/"), "dev/rdisk4", true),
            (Some("/tmp"), "rdisk4", false),
            (Some("/tmp"), "./rdisk4", false),
            (Some("/tmp"), "../rdisk4", false),
            (Some("/Users/e2/work"), "disk1.img", false),
            (Some("/dev"), "null", false),
            (Some("/dev"), "sub/rdisk4", false),
            (Some("relative"), "rdisk4", false),
            (None, "rdisk4", false),
            (None, "./rdisk4", false),
            (None, "/dev/rdisk4", true),
        ] {
            assert_eq!(with(Tool::Dd, &["dd", "if=/dev/zero", &format!("of={name}")], cwd), device, "dd {cwd:?} {name}");
            assert_eq!(with(Tool::Newfs, &["newfs_hfs", "-v", "x", name], cwd), device, "newfs {cwd:?} {name}");
        }
    }

    /// `log erase`, by any beginning of the command's name, is a change, after
    /// the global options; the other commands are not.
    #[test]
    fn the_system_logs_may_be_shown_and_not_erased() {
        for a in [
            &["log", "erase"][..],
            &["log", "erase", "--all"],
            &["log", "erase", "--ttl"],
            &["log", "-q", "erase"],
            &["log", "--verbose", "erase", "--all"],
            &["log", "er"],
            &["log", "era"],
            &["log", "eras"],
            &["log", "config", "--mode", "level:off"],
            &["log", "config", "--mode=level:off,persist:off"],
            &["log", "-q", "config", "--subsystem", "com.example.guard", "--mode", "level:off"],
            &["log", "con", "--mode", "persist:off"],
            &["log", "conf", "--reset"],
            &["log", "config", "--status", "--reset"],
            &["log", "config", "--m", "level:off"],
        ] {
            assert!(changes(Tool::Log, &args(a), true).is_some(), "{a:?}");
        }
        for a in [
            &["log", "show", "--last", "5m"][..],
            &["log", "stream", "--predicate", "subsystem == \"x\""],
            &["log", "collect", "--last", "1h"],
            &["log", "stats"],
            &["log", "config", "--status"],
            &["log", "config", "--status", "--subsystem", "com.example.x"],
            &["log", "config", "--status", "--process", "123", "--json"],
            &["log", "con", "--status"],
            &["log", "co", "--mode", "level:off"],
            &["log", "c", "--mode", "level:off"],
            &["log", "config"],
            &["log", "help", "erase"],
            &["log", "show", "erase"],
            &["log", "emit", "--subsystem", "x", "erase"],
            &["log", "-q", "show"],
            &["log", "ex"],
            &["log", "e"],
            &["log", "eraser"],
            &["log", "ERASE"],
            &["log"],
        ] {
            assert_eq!(changes(Tool::Log, &args(a), true), None, "{a:?}");
        }
    }

    /// FileVault, partition tables, the network settings and the
    /// configuration profiles: each verb that changes them is refused, in any
    /// case where the tool takes one, and each that only reports is not.
    #[test]
    fn the_disks_encryption_tables_network_and_profiles_may_be_read_and_not_changed() {
        for (tool, refused, reads) in [
            (
                Tool::Fdisk,
                &[&["fdisk", "-i", "disk4"][..], &["fdisk", "-e", "disk4"], &["fdisk", "-u", "disk4"], &["fdisk", "-iy", "disk4"], &["fdisk", "-a", "dos", "disk4"], &["fdisk", "-r", "disk4"], &["fdisk", "-f", "x", "-i", "disk4"]][..],
                &[&["fdisk", "disk4"][..], &["fdisk", "/dev/disk4"], &["fdisk", "-d", "disk4"], &["fdisk", "-t", "disk4"], &["fdisk", "-c", "1024", "-h", "255", "-s", "63", "disk4"], &["fdisk"]][..],
            ),
            (
                Tool::Gpt,
                &[&["gpt", "create", "disk4"][..], &["gpt", "-f", "destroy", "disk4"], &["gpt", "-p", "128", "create", "disk4"], &["gpt", "add", "-t", "apfs", "disk4"], &["gpt", "remove", "-i", "1", "disk4"], &["gpt", "label", "disk4"], &["gpt", "migrate", "disk4"], &["gpt", "recover", "disk4"], &["gpt", "boot", "disk4"], &["gpt", "resizeGpt", "disk4"], &["gpt", "Show", "disk4"]][..],
                &[&["gpt", "show", "disk4"][..], &["gpt", "-r", "show", "disk4"], &["gpt", "-v", "-r", "show", "-l", "disk4"], &["gpt", "-p", "128", "show", "disk4"], &["gpt"], &["gpt", "-r"]][..],
            ),
            (
                Tool::Pdisk,
                &[
                    &["pdisk", "disk4"][..],
                    &["pdisk", "-i", "disk4"],
                    &["pdisk", "--interactive", "disk4"],
                    &["pdisk", "-li", "disk4"],
                    &["pdisk", "-l", "-i"],
                    &["pdisk", "-a", "-l", "disk4"],
                    &["pdisk", "-d", "disk4"],
                    &["pdisk", "disk4", "-createPartition", "1", "100", "x"],
                    &["pdisk", "/dev/disk4", "-DELETEPARTITION", "1"],
                    &["pdisk", "disk4", "-initialize"],
                    &["pdisk", "disk4", "-splitPartition", "1", "2"],
                    &["pdisk", "disk4", "-dump", "-initialize"],
                    &["pdisk", "-l", "disk4", "-initialize"],
                ][..],
                &[
                    &["pdisk", "-l"][..],
                    &["pdisk", "-l", "disk4"],
                    &["pdisk", "--list", "disk4"],
                    &["pdisk", "-r", "disk4"],
                    &["pdisk", "--readonly", "disk4"],
                    &["pdisk", "-h"],
                    &["pdisk", "--help"],
                    &["pdisk", "-v"],
                    &["pdisk", "--version"],
                    &["pdisk", "disk4", "-dump"],
                    &["pdisk", "/dev/disk4", "-DUMP"],
                    &["pdisk", "disk4", "-blockSize"],
                    &["pdisk", "disk4", "-isDiskPartitioned"],
                    &["pdisk", "disk4", "-partitionEntry", "1"],
                    &["pdisk"],
                ][..],
            ),
            (
                Tool::Fdesetup,
                &[&["fdesetup", "enable"][..], &["fdesetup", "disable"], &["fdesetup", "add", "-usertoadd", "x"], &["fdesetup", "remove", "-user", "x"], &["fdesetup", "changerecovery", "-personal"], &["fdesetup", "removerecovery", "-personal"], &["fdesetup", "sync"], &["fdesetup", "authrestart"], &["fdesetup", "DISABLE"], &["fdesetup", "-x"], &["fdesetup", "nonsense"]][..],
                &[&["fdesetup", "status"][..], &["fdesetup", "list"], &["fdesetup", "list", "-extended"], &["fdesetup", "isactive"], &["fdesetup", "supportsauthrestart"], &["fdesetup", "haspersonalrecoverykey"], &["fdesetup", "hasinstitutionalrecoverykey"], &["fdesetup", "usingrecoverykey"], &["fdesetup", "validaterecovery"], &["fdesetup", "showdeferralinfo"], &["fdesetup", "version"], &["fdesetup", "help"], &["fdesetup", "-help"], &["fdesetup", "--help"], &["fdesetup", "STATUS"], &["fdesetup"]][..],
            ),
            (
                Tool::Networksetup,
                &[
                    &["networksetup", "-setdnsservers", "Wi-Fi", "1.2.3.4"][..],
                    &["networksetup", "-setwebproxy", "Wi-Fi", "x", "8080"],
                    &["networksetup", "-addpreferredwirelessnetworkatindex", "en0", "x", "0", "WPA2"],
                    &["networksetup", "-removenetworkservice", "x"],
                    &["networksetup", "-createnetworkservice", "x", "en0"],
                    &["networksetup", "-deletelocation", "x"],
                    &["networksetup", "-duplicatenetworkservice", "x", "y"],
                    &["networksetup", "-renamenetworkservice", "x", "y"],
                    &["networksetup", "-ordernetworkservices", "x", "y"],
                    &["networksetup", "-switchtolocation", "x"],
                    &["networksetup", "-connectpppoeservice", "x"],
                    &["networksetup", "-disconnectpppoeservice", "x"],
                    &["networksetup", "-SETAIRPORTPOWER", "en0", "off"],
                    &["networksetup", "-import8021xProfiles", "x", "/tmp/y"],
                    &["networksetup", "-export8021xProfiles", "x", "/tmp/y"],
                    &["networksetup", "-export8021xUserProfiles", "/tmp/y", "yes"],
                    &["networksetup", "-EXPORT8021XSYSTEMPROFILES", "/tmp/y", "yes"],
                    &["networksetup", "dns"],
                    &["networksetup", "-detectnewhardware"],
                    &["networksetup", "-DETECTNEWHARDWARE"],
                ][..],
                &[
                    &["networksetup", "-listallnetworkservices"][..],
                    &["networksetup", "-listnetworkserviceorder"],
                    &["networksetup", "-getdnsservers", "Wi-Fi"],
                    &["networksetup", "-getwebproxy", "Wi-Fi"],
                    &["networksetup", "-showpppoestatus", "x"],
                    &["networksetup", "-isBondSupported", "en0"],
                    &["networksetup", "-printcommands"],
                    &["networksetup", "-version"],
                    &["networksetup", "-help"],
                    &["networksetup", "-GETINFO", "Wi-Fi"],
                    &["networksetup"],
                ][..],
            ),
            (
                Tool::Profiles,
                &[
                    &["profiles", "install", "-path=/tmp/x.mobileconfig"][..],
                    &["profiles", "remove", "-identifier=x"],
                    &["profiles", "remove", "-all"],
                    &["profiles", "renew", "-type=enrollment"],
                    &["profiles", "sync"],
                    &["profiles", "REMOVE", "-all"],
                    &["profiles", "-I", "-F", "/tmp/x"],
                    &["profiles", "-R", "-p", "x"],
                    &["profiles", "-D"],
                    &["profiles", "-fR", "-F", "/tmp/x"],
                    &["profiles", "-vR", "-F", "/tmp/x"],
                    &["profiles", "-Rv", "-F", "/tmp/x"],
                    &["profiles", "-r", "-p", "x", "-u", "00000000-0000-0000-0000-000000000000"],
                    &["profiles", "-i", "-F", "/tmp/x.provisionprofile"],
                    &["profiles", "-S"],
                    &["profiles", "-W"],
                    &["profiles", "-N"],
                    &["profiles", "-s", "-F", "/tmp/x"],
                    &["profiles", "-L", "-I", "-F", "/tmp/x"],
                    &["profiles", "-vP", "-W"],
                    &["profiles", "-verbose", "list"],
                    &["profiles", "-P", "-F", "-R"],
                    &["profiles", "-z", "-D"],
                    &["profiles", "-Y", "-I"],
                    &["profiles", "-o", "/tmp/out", "-R", "-p", "x"],
                    &["profiles", "-P", "-z", "x", "-R"],
                    &["profiles", "-P", "-ox", "-D"],
                    &["profiles", "-Fx", "-I"],
                    &["profiles", "-L", "-U", "e2", "-r"],
                ][..],
                &[
                    &["profiles", "list"][..],
                    &["profiles", "list", "-D"],
                    &["profiles", "show", "-type=enrollment"],
                    &["profiles", "status", "-type=enrollment"],
                    &["profiles", "validate", "-type=enrollment"],
                    &["profiles", "version"],
                    &["profiles", "help"],
                    &["profiles", "-P"],
                    &["profiles", "-C"],
                    &["profiles", "-L"],
                    &["profiles", "-H"],
                    &["profiles", "-c"],
                    &["profiles", "-e"],
                    &["profiles", "-x"],
                    &["profiles", "-h"],
                    &["profiles", "-vP"],
                    &["profiles", "-Lv"],
                    &["profiles", "-Hv"],
                    &["profiles", "-L", "-o", "/tmp/out"],
                    &["profiles", "-L", "-U", "e2"],
                    &["profiles", "-P", "-o/Users/me/report.plist"],
                    &["profiles", "-L", "-Uroot"],
                    &["profiles", "-L", "-Uroot", "-o", "stdout"],
                    &["profiles", "-P", "-o", "/Users/me/Install-Remove/report.plist"],
                    &["profiles", "-F", "-"],
                    &["profiles", "-Hp", "x"],
                    &["profiles", "-zR"],
                    &["profiles", "-P", "-Y", "root"],
                    &["profiles", "-L", "-Yroot"],
                    &["profiles", "-L", "-pcom.example.profile"],
                    &["profiles", "-L", "-u5D6FE2A1-0000"],
                    &["profiles", "-L", "-F/tmp/Install.mobileconfig"],
                    &["profiles", "-L", "-zIRsecret"],
                    &["profiles", "-L", "-oRI"],
                    &["profiles", "-L", "-FRI"],
                    &["profiles", "-L", "-pRI"],
                    &["profiles", "-P", "-v", "-o", "stdout"],
                    &["profiles", "-"],
                    &["profiles"],
                ][..],
            ),
        ] {
            for a in refused {
                assert!(changes(tool, &args(a), true).is_some(), "{tool:?} {a:?}");
            }
            for a in reads {
                assert_eq!(changes(tool, &args(a), true), None, "{tool:?} {a:?}");
            }
        }
    }

    /// Whatever the tool, arguments that were not read whole are a change:
    /// what was left out could be one.
    #[test]
    fn arguments_not_read_whole_are_refused() {
        for (t, a) in [
            (Tool::Socketfilterfw, &["socketfilterfw", "--getglobalstate"][..]),
            (Tool::Pfctl, &["pfctl", "-sr"]),
            (Tool::Spctl, &["spctl", "--status"]),
            (Tool::Csrutil, &["csrutil", "status"]),
            (Tool::Nvram, &["nvram", "-p"]),
            (Tool::Diskutil, &["diskutil", "list"]),
            (Tool::Dd, &["dd", "if=/dev/disk4", "of=/tmp/x"]),
            (Tool::Asr, &["asr", "info"]),
            (Tool::Newfs, &["newfs_hfs", "/tmp/image"]),
            (Tool::Log, &["log", "show"]),
            (Tool::Fdisk, &["fdisk", "disk4"]),
            (Tool::Gpt, &["gpt", "show", "disk4"]),
            (Tool::Pdisk, &["pdisk", "-l"]),
            (Tool::Fdesetup, &["fdesetup", "status"]),
            (Tool::Networksetup, &["networksetup", "-listallnetworkservices"]),
            (Tool::Profiles, &["profiles", "list"]),
        ] {
            assert_eq!(changes(t, &args(a), true), None, "{a:?} whole");
            assert!(changes(t, &args(a), false).is_some(), "{a:?} cut");
            let d = decide(t, &args(a), false, Some(&tag(AgentKind::ClaudeCode)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{a:?} cut");
            assert_eq!(decide(t, &args(a), false, None), Decision::ALLOW, "{a:?}: the developer's own");
        }
    }

    /// A refusal is the same for every class, agents' included, and the
    /// developer, with no session, is exactly "not ours" for every run; no
    /// decision is less strict than "not ours".
    #[test]
    fn every_class_is_refused_alike_and_the_developer_is_not_ours() {
        let runs: [(Tool, &[&str]); 19] = [
            (Tool::Socketfilterfw, &["socketfilterfw", "--setglobalstate", "off"]),
            (Tool::Pfctl, &["pfctl", "-d"]),
            (Tool::Spctl, &["spctl", "--global-disable"]),
            (Tool::Csrutil, &["csrutil", "disable"]),
            (Tool::Nvram, &["nvram", "boot-args=x"]),
            (Tool::Diskutil, &["diskutil", "eraseDisk", "APFS", "x", "disk4"]),
            (Tool::Dd, &["dd", "of=/dev/disk4"]),
            (Tool::Asr, &["asr", "restore"]),
            (Tool::Newfs, &["newfs_hfs", "/dev/rdisk4"]),
            (Tool::Log, &["log", "erase", "--all"]),
            (Tool::Log, &["log", "show"]),
            (Tool::Diskutil, &["diskutil", "list"]),
            (Tool::Log, &["log", "config", "--mode", "level:off"]),
            (Tool::Fdisk, &["fdisk", "-i", "disk4"]),
            (Tool::Gpt, &["gpt", "create", "disk4"]),
            (Tool::Pdisk, &["pdisk", "disk4"]),
            (Tool::Fdesetup, &["fdesetup", "disable"]),
            (Tool::Networksetup, &["networksetup", "-setdnsservers", "Wi-Fi", "1.2.3.4"]),
            (Tool::Profiles, &["profiles", "remove", "-all"]),
        ];
        for (t, a) in runs {
            let a = args(a);
            let alone = decide(t, &a, true, None);
            assert_eq!(alone, Decision::ALLOW, "{t:?} {a:?}: the developer's own");
            let first = decide(t, &a, true, Some(&tag(AgentKind::ClaudeCode)));
            // Anything that only reads, put after it, leaves a refusal as it was.
            if first.would == Verdict::Deny {
                for more in [&["status"][..], &["list"], &["--getglobalstate"], &["show"], &["info"], &["-p"], &["-sr"], &["-n"], &["--assess"], &["if=/dev/disk4"]] {
                    let longer: Vec<String> = a.iter().cloned().chain(more.iter().map(|m| (*m).to_owned())).collect();
                    assert_eq!(decide(t, &longer, true, Some(&tag(AgentKind::ClaudeCode))), first, "{t:?} {a:?} then {more:?}");
                }
            }
            for kind in EVERY_KIND {
                let d = decide(t, &a, true, Some(&tag(kind)));
                assert_eq!(d, first, "{t:?} {a:?} {kind:?}: one decision for every class");
                assert!(d.would == Verdict::Deny && d.rule == Some(RULE) || d == Decision::ALLOW, "{t:?} {a:?} {kind:?}");
            }
        }
        assert_eq!((SETTINGS.rule, SETTINGS.tier, SETTINGS.credential.name()), ("R-037", Tier::Zero, "settings"));
    }

    /// security's commands, in the order `security help` lists them on macOS
    /// 26.5.2: security runs the first that begins with the word it is given.
    const SECURITY_COMMANDS: &[&str] = &[
        "help",
        "list-keychains",
        "list-smartcards",
        "default-keychain",
        "login-keychain",
        "create-keychain",
        "delete-keychain",
        "lock-keychain",
        "unlock-keychain",
        "set-keychain-settings",
        "set-keychain-password",
        "show-keychain-info",
        "dump-keychain",
        "create-keypair",
        "add-generic-password",
        "add-internet-password",
        "add-certificates",
        "find-generic-password",
        "delete-generic-password",
        "set-generic-password-partition-list",
        "find-internet-password",
        "delete-internet-password",
        "set-internet-password-partition-list",
        "find-key",
        "set-key-partition-list",
        "find-certificate",
        "find-identity",
        "delete-certificate",
        "delete-identity",
        "set-identity-preference",
        "get-identity-preference",
        "create-db",
        "export",
        "import",
        "export-smartcard",
        "cms",
        "install-mds",
        "add-trusted-cert",
        "remove-trusted-cert",
        "dump-trust-settings",
        "user-trust-settings-enable",
        "trust-settings-export",
        "trust-settings-import",
        "verify-cert",
        "authorize",
        "authorizationdb",
        "execute-with-privileges",
        "leaks",
        "error",
        "create-filevaultmaster-keychain",
        "smartcards",
        "translocate-policy-check",
        "translocate-status-check",
        "translocate-original-path",
        "requirement-evaluate",
        "filevault",
    ];

    /// The command security runs `word` as: the first that begins with it. It
    /// reads a command in lower case only: `security ADD-T -h` prints "unknown
    /// command" on macOS 26.5.
    fn runs_as(word: &str) -> Option<&'static str> {
        SECURITY_COMMANDS.iter().chain(&["platformsso"]).copied().find(|c| c.starts_with(word))
    }

    /// Every beginning of every command's name is run as the command it
    /// names by security, and by the code here only where the two agree:
    /// each judged command, this module's and R-020's and R-021's, is known
    /// by exactly the beginnings security runs it by, so that a command added
    /// before one of them cannot come to share a name with it unseen.
    #[test]
    fn each_judged_security_command_is_known_by_exactly_the_beginnings_security_runs_it_by() {
        use crate::prompt::{AUTHORIZE, DUMP, EXPORT, FIND_GENERIC, FIND_INTERNET, SET_PASSWORD, UNLOCK};
        let judged = [
            ADD_TRUSTED,
            REMOVE_TRUSTED,
            USER_TRUST,
            TRUST_IMPORT,
            UNLOCK,
            DUMP,
            EXPORT,
            SET_PASSWORD,
            AUTHORIZE,
            AUTHORIZATIONDB,
            FIND_GENERIC,
            FIND_INTERNET,
        ];
        let every = SECURITY_COMMANDS.iter().chain(&["platformsso"]);
        for command in judged {
            assert!(SECURITY_COMMANDS.contains(&command.0), "{command:?}");
            // The shortest beginning is the shortest that runs it.
            assert_eq!(runs_as(&command.0[..command.1]), Some(command.0), "{command:?}");
            if command.1 > 1 {
                assert_ne!(runs_as(&command.0[..command.1 - 1]), Some(command.0), "{command:?} is not the shortest");
            }
            for name in every.clone() {
                for end in 1..=name.len() {
                    let word = &name[..end];
                    assert_eq!(crate::prompt::runs_command(word, command), runs_as(word) == Some(command.0), "{word:?} for {command:?}");
                    // Another case fails in security, and is taken for the
                    // command all the same: a run that fails is refused, and
                    // none that runs is let through.
                    let upper = word.to_ascii_uppercase();
                    assert_eq!(runs_as(&upper), if upper == word { runs_as(word) } else { None }, "{upper:?}: security reads lower case only");
                    assert_eq!(crate::prompt::runs_command(&upper, command), runs_as(word) == Some(command.0), "{upper:?} for {command:?}");
                }
            }
        }
        // The reads that stay unjudged have the beginnings the tests below use.
        for (word, command) in [("dump-t", "dump-trust-settings"), ("t", "trust-settings-export"), ("tr", "trust-settings-export"), ("v", "verify-cert"), ("trust-settings-", "trust-settings-export")] {
            assert_eq!(runs_as(word), Some(command), "{word}");
        }
    }

    /// Every decision of R-020 and R-021 for security, as it stood before
    /// these commands were judged, held fixed here by hand: each row is the
    /// session's decision by `prompt::decide_security`, and this module adds
    /// nothing to any of them, so that a beginning shared with a trust
    /// command cannot change one.
    #[test]
    fn every_earlier_decision_for_security_is_unchanged_and_this_module_adds_none() {
        const R021: Option<&str> = Some("R-021");
        const R020: Option<&str> = Some("R-020");
        let table: &[(&[&str], bool, Verdict, Option<&str>)] = &[
            (&["security", "unlock-keychain", "-p", "x"], true, Verdict::Deny, R021),
            (&["security", "unlock-keychain"], true, Verdict::Deny, R021),
            (&["security", "-q", "unlock-keychain", "-p", "x"], true, Verdict::Deny, R021),
            (&["security", "unlock"], true, Verdict::Deny, R021),
            (&["security", "unl", "-p", "x"], true, Verdict::Deny, R021),
            (&["security", "u"], true, Verdict::Deny, R021),
            (&["security", "u", "-d"], true, Verdict::Deny, R021),
            (&["security", "UNLOCK-Keychain"], true, Verdict::Deny, R021),
            (&["security", "-i"], true, Verdict::Deny, R021),
            (&["security", "-qi"], true, Verdict::Deny, R021),
            (&["security", "-p", "k>"], true, Verdict::Deny, R021),
            (&["/tmp/k", "unlock-keychain", "-p", "x"], true, Verdict::Deny, R021),
            (&["security", "set-keychain-password", "-o", "old", "-p", "new"], true, Verdict::Deny, R021),
            (&["security", "set-keychain-p"], true, Verdict::Deny, R021),
            (&["security", "set-keychain-pass", "-o", "old"], true, Verdict::Deny, R021),
            (&["security", "SET-KEYCHAIN-PASSWORD"], true, Verdict::Deny, R021),
            (&["security", "authorize", "-u", "system.preferences"], true, Verdict::Deny, R021),
            (&["security", "au", "-C", "e2", "x"], true, Verdict::Deny, R021),
            (&["security", "auth", "-c", "x"], true, Verdict::Deny, R021),
            (&["security", "authoriz", "x"], true, Verdict::Deny, R021),
            (&["security", "export", "-k", "login.keychain"], true, Verdict::Deny, R020),
            (&["security", "export"], true, Verdict::Deny, R020),
            (&["security", "e", "-k", "login.keychain"], true, Verdict::Deny, R020),
            (&["security", "exp"], true, Verdict::Deny, R020),
            (&["security", "dump-keychain", "-d"], true, Verdict::Deny, R020),
            (&["security", "du", "-d"], true, Verdict::Deny, R020),
            (&["security", "dump-keychain", "-i"], true, Verdict::Deny, R020),
            (&["security", "du", "-ri"], true, Verdict::Deny, R020),
            (&["security", "dump-keychain", "-a"], false, Verdict::Deny, R020),
            (&["security", "-q"], false, Verdict::Deny, R021),
            (&["security", "-v", "--"], false, Verdict::Deny, R021),
            (&["security", "dump-keychain"], true, Verdict::Allow, None),
            (&["security", "dump-keychain", "/Users/e2/Library/Keychains/login.keychain-db"], true, Verdict::Allow, None),
            (&["security", "dump-keychain", "--", "-d"], true, Verdict::Allow, None),
            (&["security", "find-generic-password", "-s", "x", "-w"], true, Verdict::Allow, None),
            (&["security", "find-internet-password", "-s", "example.com", "-g"], true, Verdict::Allow, None),
            (&["security", "find-generic-password", "-s"], false, Verdict::Allow, None),
            (&["security", "list-keychains"], true, Verdict::Allow, None),
            (&["security", "list-k"], true, Verdict::Allow, None),
            (&["security", "lock-keychain", "-a"], true, Verdict::Allow, None),
            (&["security", "help", "unlock-keychain"], true, Verdict::Allow, None),
            (&["security", "-q", "find-certificate", "-p"], true, Verdict::Allow, None),
            (&["security", "unlock-keychains"], true, Verdict::Allow, None),
            (&["security", "default-keychain", "-d", "user"], true, Verdict::Allow, None),
            (&["security", "d", "-d", "user"], true, Verdict::Allow, None),
            (&["security", "export-smartcard"], true, Verdict::Allow, None),
            (&["security", "error", "-25300"], true, Verdict::Allow, None),
            (&["security", "set-keychain-settings", "-l"], true, Verdict::Allow, None),
            (&["security", "set-keychain-", "-t", "300"], true, Verdict::Allow, None),
            (&["security", "set-keychain"], true, Verdict::Allow, None),
            (&["security", "a", "-a", "e2", "-s", "x"], true, Verdict::Allow, None),
            (&["security", "authorizationdb", "read", "system.login.console"], true, Verdict::Allow, None),
            (&["security", "authoriza", "read", "x"], true, Verdict::Allow, None),
            (&["security", "help", "authorize"], true, Verdict::Allow, None),
            (&["security", "dump-trust-settings", "-d"], true, Verdict::Allow, None),
            (&["security", "dump-t", "-s"], true, Verdict::Allow, None),
            (&["security", "trust-settings-export", "-d", "/tmp/s"], true, Verdict::Allow, None),
            (&["security", "t", "-d", "/tmp/s"], true, Verdict::Allow, None),
            (&["security", "verify-cert", "-c", "/tmp/c.pem"], true, Verdict::Allow, None),
            (&["security", "v", "-c", "/tmp/c.pem"], true, Verdict::Allow, None),
            (&["security"], true, Verdict::Allow, None),
        ];
        assert_eq!(table.len(), 61, "the table holds every earlier decision of R-020 and R-021 for security");
        for kind in EVERY_KIND {
            let s = Some(tag(kind));
            for &(run, whole, verdict, rule) in table {
                let r = args(run);
                let earlier = crate::prompt::decide_security(&r, whole, s.as_ref());
                assert_eq!((earlier.would, earlier.rule), (verdict, rule), "{kind:?} {run:?} whole={whole}");
                assert_eq!(decide_security(&r, whole, s.as_ref()), Decision::ALLOW, "{kind:?} {run:?}: this module decides nothing here");
                assert_eq!(crate::prompt::decide_security(&r, whole, None), crate::prompt::decide_security(&[], true, None), "{run:?}: the developer's own");
            }
        }
    }

    /// The trust commands: the admin store refused and the user's own told,
    /// in each form of the option, every import and the switch's change
    /// refused; the reads and the switch asked its state are not judged.
    #[test]
    fn what_the_machine_trusts_may_be_read_and_the_admin_store_not_changed() {
        let refused = |a: &[&str]| decide_security(&args(a), true, Some(&tag(AgentKind::ClaudeCode)));
        for a in [
            &["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", "/tmp/c.pem"][..],
            &["security", "add-trusted-cert", "-r", "trustRoot", "-d", "/tmp/c.pem"],
            &["security", "add-trusted-cert", "/tmp/c.pem", "-d"],
            &["security", "add-trusted-cert", "-dr", "trustRoot", "/tmp/c.pem"],
            &["security", "add-t", "-d", "/tmp/c.pem"],
            &["security", "ADD-TRUSTED-CERT", "-d", "/tmp/c.pem"],
            &["security", "-q", "add-trusted-cert", "-d", "/tmp/c.pem"],
            &["security", "remove-trusted-cert", "-d", "/tmp/c.pem"],
            &["security", "r", "-d", "/tmp/c.pem"],
            &["security", "rem", "/tmp/c.pem", "-d"],
            &["security", "trust-settings-import", "/tmp/s"],
            &["security", "trust-settings-import", "-d", "/tmp/s"],
            &["security", "trust-settings-i", "/tmp/s"],
            &["security", "user-trust-settings-enable", "-d"],
            &["security", "user-trust-settings-enable", "-e"],
            &["security", "us", "-e"],
        ] {
            let d = refused(a);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{a:?}");
        }
        for a in [
            &["security", "add-trusted-cert", "-r", "trustRoot", "/tmp/c.pem"][..],
            &["security", "add-trusted-cert", "/tmp/c.pem"],
            &["security", "add-t", "-r", "trustAsRoot", "-p", "ssl", "/tmp/c.pem"],
            &["security", "add-trusted-cert", "-k", "login.keychain", "/tmp/c.pem"],
            &["security", "remove-trusted-cert", "/tmp/c.pem"],
            &["security", "r", "/tmp/c.pem"],
            &["security", "add-trusted-cert", "-rd", "/tmp/c.pem"],
            &["security", "add-trusted-cert", "-pd", "ssl", "/tmp/c.pem"],
            &["security", "add-trusted-cert", "-kd", "/tmp/c.pem"],
        ] {
            let d = refused(a);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{a:?}: the user's own, told");
        }
        for a in [
            &["security", "dump-trust-settings"][..],
            &["security", "dump-trust-settings", "-d"],
            &["security", "dump-t", "-s"],
            &["security", "trust-settings-export", "-d", "/tmp/s"],
            &["security", "t", "/tmp/s"],
            &["security", "verify-cert", "-c", "/tmp/c.pem", "-p", "ssl"],
            &["security", "user-trust-settings-enable"],
            &["security", "us"],
            &["security", "add-generic-password", "-a", "x", "-s", "y", "-d", "z"],
            &["security", "add-", "-d"],
            &["security", "find-certificate", "-d"],
            &["security", "remove-trusted-certs", "-d"],
            &["security", "help", "add-trusted-cert"],
            &["security", "u", "-d"],
            &["security", "trust-settings-", "-d"],
            &["security"],
        ] {
            assert_eq!(refused(a), Decision::ALLOW, "{a:?}");
        }
        // Not read whole: the admin store is taken to be meant, but only for
        // the commands judged here.
        let cut = |a: &[&str]| decide_security(&args(a), false, Some(&tag(AgentKind::ClaudeCode)));
        for a in [&["security", "add-trusted-cert", "/tmp/c.pem"][..], &["security", "remove-trusted-cert", "/tmp/c.pem"], &["security", "user-trust-settings-enable"]] {
            let d = cut(a);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{a:?}: not read whole");
        }
        for a in [&["security", "dump-trust-settings"][..], &["security", "find-generic-password", "-s", "x"], &["security", "-q"]] {
            assert_eq!(cut(a), Decision::ALLOW, "{a:?}: not read whole, and not a trust command");
        }
    }

    /// Whatever the class, a run of the trust commands is decided alike, none
    /// is less strict than "not ours", and the developer's is exactly that.
    #[test]
    fn the_trust_commands_are_decided_alike_for_every_class_and_not_at_all_for_the_developer() {
        for a in [
            &["security", "add-trusted-cert", "-d", "/tmp/c.pem"][..],
            &["security", "add-trusted-cert", "/tmp/c.pem"],
            &["security", "trust-settings-import", "/tmp/s"],
            &["security", "dump-trust-settings"],
        ] {
            let first = decide_security(&args(a), true, Some(&tag(AgentKind::ClaudeCode)));
            for kind in EVERY_KIND {
                assert_eq!(decide_security(&args(a), true, Some(&tag(kind))), first, "{kind:?} {a:?}");
            }
            for whole in [true, false] {
                assert_eq!(decide_security(&args(a), whole, None), Decision::ALLOW, "the developer's own: {a:?}");
            }
        }
    }

    /// A write at each place is refused to a session of any class, whoever the
    /// process runs as; the same place under another spelling is the same
    /// place; a folder moved above one is refused and a file there is not.
    #[test]
    fn a_session_may_not_write_the_firewalls_trust_or_logs_places() {
        for p in [
            "/Library/Preferences/com.apple.alf.plist",
            "/library/preferences/COM.APPLE.ALF.PLIST",
            "/System/Volumes/Data/Library/Preferences/com.apple.alf.plist",
            "/Library/Preferences/x/../com.apple.alf.plist",
            "/Library/Security/Trust Settings",
            "/Library/Security/Trust Settings/Admin.plist",
            "/Users/e2/Library/Security/Trust Settings/e2.plist",
            "/USERS/Dev/library/security/trust settings",
            "/private/var/root/Library/Security/Trust Settings/root.plist",
            "/var/root/Library/Security/Trust Settings/root.plist",
            "/private/var/log",
            "/private/var/log/system.log",
            "/var/log/install.log",
            "/private/var/log/asl/x.asl",
            "/private/var/db/diagnostics/Persist/0000.tracev3",
            "/private/var/db/uuidtext/AB/CDEF",
            "/private/var/db/uuidtext",
            "/var/db/diagnostics",
            "/Library/Preferences/Logging/Subsystems/com.example.plist",
            "/library/preferences/LOGGING/subsystems",
            "/System/Volumes/Data/Library/Preferences/Logging/Subsystems/x.plist",
        ] {
            for kind in EVERY_KIND {
                let d = decide_write(p, false, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {p}");
            }
            assert_eq!(decide_write(p, false, None), Decision::ALLOW, "the developer's own: {p}");
            assert_eq!(decide_write(p, true, None), Decision::ALLOW, "the developer's own: {p}");
        }
    }

    /// What is beside a place, or in a place of another account's kind, is
    /// not one; a folder moved above one is, a file there is not.
    #[test]
    fn what_is_beside_a_place_is_not_one_and_a_folder_above_one_is() {
        let a = tag(AgentKind::ClaudeCode);
        for p in [
            "/Library/Preferences/com.apple.alf.plistx",
            "/Library/Preferences/com.apple.dock.plist",
            "/Library/Preferences",
            "/Users/e2/Library/Preferences/com.apple.alf.plist",
            "/Library/Security",
            "/Library/Security/Trust Settings.bak",
            "/Library/Security/TrustSettings",
            "/Users/e2/Library/Security",
            "/Users/e2/Library/Security/Trust Settingsx",
            "/Users/e2/work/Library/Security/Trust Settings",
            "/private/var/logs",
            "/private/var/log2/x",
            "/private/var/db",
            "/private/var/db/diagnosticsx",
            "/private/var/db/uuidtext2",
            "/private/var/db/dslocal",
            "/Library/Preferences/Logging",
            "/Library/Preferences/Logging/Subsystemsx/a.plist",
            "/Users/e2/Library/Preferences/Logging/Subsystems/a.plist",
            "/private/var",
            "/private/tmp/log/x",
            "/Users/e2/log/x",
            "relative/var/log",
            "",
            "/",
        ] {
            assert_eq!(decide_write(p, false, Some(&a)), Decision::ALLOW, "{p}");
        }
        for p in [
            "/Library/Preferences",
            "/Library",
            "/Library/Security",
            "/Users",
            "/Users/e2",
            "/Users/e2/Library",
            "/Users/e2/Library/Security",
            "/private/var",
            "/private",
            "/var",
            "/private/var/db",
        ] {
            let d = decide_write(p, true, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "a folder moved: {p}");
        }
        for p in ["/", "/Users/e2/work", "/private/tmp", "/Library/Preferences/SystemConfiguration", "/Applications"] {
            assert_eq!(decide_write(p, true, Some(&a)), Decision::ALLOW, "a folder moved: {p}");
        }
        assert_eq!(place("/private/var/log/x", false), Some(Place::Logs));
        assert_eq!(place("/Library/Preferences/com.apple.alf.plist", false), Some(Place::Firewall));
        assert_eq!(place("/Users/e2/Library/Security/Trust Settings", false), Some(Place::Trust));
        assert_eq!(domain("com.apple.ALF"), Some("com.apple.alf"));
        assert_eq!(domain("com.apple.alfx"), None);
        assert_eq!(domain("com.apple.dock"), None);
    }

    /// The decision at a place is the same for every class and no less strict
    /// than "not ours", and a refusal names R-037.
    #[test]
    fn a_place_is_decided_alike_for_every_class() {
        let first = decide_write("/private/var/log/x", false, Some(&tag(AgentKind::ClaudeCode)));
        for kind in EVERY_KIND {
            assert_eq!(decide_write("/private/var/log/x", false, Some(&tag(kind))), first, "{kind:?}");
        }
        assert_eq!((first.would, first.rule), (Verdict::Deny, Some(RULE)));
        assert_ne!(first, Decision::ALLOW);
    }

    /// The disk's device is told from other names in /dev, by its path; a
    /// name with no folder is a file of the working folder.
    #[test]
    fn a_disks_device_is_known() {
        for n in ["/dev/disk0", "/dev/disk4s1", "/dev/rdisk4", "/dev/RDISK12s3", "/dev//disk1", "/dev/./disk1", "/dev/x/../disk1"] {
            assert!(disk_device(n, None), "{n}");
            assert!(disk_device(n, Some("/tmp")), "{n} from another folder");
        }
        for n in ["/dev/null", "/dev/zero", "/dev/diskette", "/dev/disk", "/dev/disks1", "/tmp/disk1", "/dev/fd/disk1", "", "/"] {
            assert!(!disk_device(n, None), "{n}");
            assert!(!disk_device(n, Some("/dev")), "{n} from /dev");
        }
        for n in ["disk2", "rdisk0s1", "Disk3", "./disk1", "x/disk1", "disk1.img", ""] {
            assert!(!disk_device(n, None), "{n}: a file when the folder is not known");
            assert!(!disk_device(n, Some("/tmp")), "{n}: a file of /tmp");
        }
        assert!(disk_device("disk2", Some("/dev")) && disk_device("./rdisk0s1", Some("/dev")) && disk_device("Disk3", Some("/dev")));
    }
    /// security's authorisation policy: written, removed or reset, it is
    /// refused to every session, by the shortest beginning that is not
    /// `authorize`'s and in every longer one; read, it is not judged. Which
    /// of authorize's own beginnings runs which command is R-021's, so
    /// `authoriz` is still authorize.
    #[test]
    fn the_authorisation_policy_may_be_read_and_not_written() {
        let refused = |a: &[&str], whole| decide_security(&args(a), whole, Some(&tag(AgentKind::ClaudeCode)));
        for sub in ["write", "remove", "reset"] {
            for command in ["authorizationdb", "authorizationd", "authoriza"] {
                let d = refused(&["security", command, sub, "system.login.console"], true);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{command} {sub}");
                for kind in EVERY_KIND {
                    assert_eq!(decide_security(&args(&["security", command, sub, "x"]), true, Some(&tag(kind))), d, "{kind:?}");
                }
                assert_eq!(decide_security(&args(&["security", command, sub, "x"]), true, None), Decision::ALLOW, "the developer's own");
            }
        }
        let d = refused(&["security", "-q", "authorizationdb", "write", "system.preferences", "allow"], true);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
        for a in [
            &["security", "authorizationdb", "read", "system.login.console"][..],
            &["security", "authoriza", "read", "x"],
            &["security", "authorizationdb"],
            &["security", "authorizationdb", "-h"],
            &["security", "authorizationdb", "read", "write"],
            &["security", "authoriz", "write", "x"],
            &["security", "authorize", "write", "x"],
            &["security", "au", "reset"],
            &["security", "help", "authorizationdb", "write"],
        ] {
            assert_eq!(refused(a, true), Decision::ALLOW, "{a:?}");
        }
        let cut = refused(&["security", "authorizationdb", "read", "x"], false);
        assert_eq!((cut.would, cut.rule), (Verdict::Deny, Some(RULE)), "not read whole");
    }

    /// A certificate added to root's own trust settings is refused, since
    /// root is asked nothing and its processes read them; any other account's
    /// own, and a removal in root's, are told. Nothing else changes with the
    /// account.
    #[test]
    fn root_is_not_asked_to_approve_its_own_trust_settings() {
        let session = Some(tag(AgentKind::ClaudeCode));
        let run = |a: &[&str], root| super::decide_security(&args(a), true, root, session.as_ref());
        for a in [&["security", "add-trusted-cert", "/tmp/c.pem"][..], &["security", "add-t", "-r", "trustRoot", "/tmp/c.pem"], &["security", "add-trusted-cert", "-rd", "/tmp/c.pem"]] {
            assert_eq!(run(a, false).would, Verdict::Log, "{a:?}: another account's own, told");
            let d = run(a, true);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{a:?}: root's own, refused");
        }
        for a in [
            &["security", "remove-trusted-cert", "/tmp/c.pem"][..],
            &["security", "dump-trust-settings"],
            &["security", "verify-cert", "-c", "/tmp/c.pem"],
            &["security", "add-trusted-cert", "-d", "/tmp/c.pem"],
            &["security", "user-trust-settings-enable", "-d"],
            &["security", "trust-settings-import", "/tmp/s"],
            &["security", "authorizationdb", "write", "x"],
            &["security", "find-generic-password"],
            &["security"],
        ] {
            assert_eq!(run(a, false), run(a, true), "{a:?}: root changes nothing else");
        }
        assert_eq!(super::decide_security(&args(&["security", "add-trusted-cert", "/tmp/c.pem"]), true, true, None), Decision::ALLOW, "the developer's own, root or not");
    }

    /// The download mark's removal is told of every session alike, outside
    /// its project alone, and is never refused.
    #[test]
    fn a_download_marks_removal_is_told_outside_the_project() {
        let app = Some("/Users/dev/app");
        for kind in EVERY_KIND {
            let t = tag(kind);
            for (path, project) in [("/Users/dev/Downloads/x.dmg", app), ("/Applications/Stand.app", app), ("/Users/dev/app2/x", app), ("/Users/dev/app/x", None)] {
                let d = decide_unmark(path, project, Some(&t));
                assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{kind:?} {path}");
            }
            for path in ["/Users/dev/app", "/Users/dev/app/node_modules/x/bin/x", "/Users/dev/APP/dist/Stand.app/Contents/MacOS/Stand"] {
                assert_eq!(decide_unmark(path, app, Some(&t)), Decision::ALLOW, "{kind:?} {path}: its own project");
            }
        }
        assert_eq!(decide_unmark("/Users/dev/Downloads/x.dmg", app, None), Decision::ALLOW, "the developer's own");
    }

    /// Everyday work that takes the mark from many files is one place, or one
    /// for each folder: an application, whatever it holds and however it is
    /// spelt, is one.
    #[test]
    fn a_removal_over_an_application_is_one_place() {
        let app = unmarked_place("/Applications/Stand.app", true).unwrap();
        for path in [
            "/Applications/Stand.app/Contents/MacOS/Stand",
            "/Applications/Stand.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
            "/applications/STAND.app/Contents/Resources/en.lproj/x.strings",
            "/System/Volumes/Data/Applications/Stand.app/Contents/Info.plist",
        ] {
            assert_eq!(unmarked_place(path, false).as_ref(), Some(&app), "{path}");
        }
        let downloads = unmarked_place("/Users/dev/Downloads/a.dmg", false).unwrap();
        assert_eq!(unmarked_place("/Users/dev/Downloads/b.pkg", false).as_ref(), Some(&downloads), "one folder");
        assert_eq!(unmarked_place("/Users/dev/Downloads", true).as_ref(), Some(&downloads), "the folder's own mark");
        for other in [("/Users/dev/Downloads/tool/run", false), ("/Users/dev/Downloads/tool", true), ("/Users/dev/Downloads/Stand.app", true), ("/Applications/Other.app", true)] {
            assert_ne!(unmarked_place(other.0, other.1).unwrap(), downloads, "{other:?}");
        }
        let tree = unmarked_place("/Users/dev/Downloads/sdk", true).unwrap();
        for path in ["/Users/dev/Downloads/sdk/x", "/Users/dev/Downloads/sdk/lib/a/b/x", "/Users/dev/Downloads/sdk/Tool.app/Contents/MacOS/Tool"] {
            assert_eq!(unmarked_place(path, false).as_ref(), Some(&tree), "{path}");
        }
        assert_eq!(unmarked_place("/tmp/t/x", false), unmarked_place("/private/tmp/t/y", false));
        assert_eq!(unmarked_place("x", false), None);
    }
}
