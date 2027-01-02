//! What a command asks of something that runs already: a directory of accounts,
//! a sign-in, the machine's sleep or a security program.

use super::access::options;
use super::acts::{changes_the_audit, operands, start_of};
use super::{last, systemctl_words};
use crate::tools::Class;

/// The scripts of Python's that are such a command.
pub(super) fn python_script(name: &str) -> bool {
    matches!(name, "samba-tool" | "ipa") || adds_to_a_domain(name)
}

/// Debian's and Red Hat's `service`, which is a shell's script.
pub(super) fn shell_script(path: &str) -> bool {
    matches!(path, "/usr/sbin/service" | "/usr/bin/service" | "/sbin/service")
}

/// Impacket's and bloodyAD's, which add an account to a Windows domain.
fn adds_to_a_domain(name: &str) -> bool {
    matches!(name, "addcomputer.py" | "impacket-addcomputer" | "bloodyAD" | "bloodyad" | "bloodyAD.py")
}

fn is_kadmin(name: &str) -> bool {
    name.split('.').next() == Some("kadmin")
}

/// Whether a command has a directory make or change an account. One that reads
/// what to do from its input is taken to.
fn changes_a_directory(name: &str, args: &[String]) -> bool {
    let is = |given: &[&str], what: &[&str], verbs: &[&str]| matches!(given, [w, v, ..] if what.contains(w) && verbs.contains(v));
    match name {
        // Samba's. Without a protocol it asks for the one the server takes.
        "net" => {
            const VERBS: [&str; 7] = ["add", "delete", "edit", "password", "rename", "addmem", "delmem"];
            let given = operands(args, "USIwWnpsdlCcFDAM", &["--user", "--authentication-file", "--server", "--ipaddress", "--workgroup", "--target-workgroup", "--configfile", "--port", "--myname", "--debuglevel", "--comment", "--container"]);
            // Samba takes its words in any case, and its manual gives capitals.
            let given: Vec<String> = given.iter().map(|w| w.to_ascii_lowercase()).collect();
            let given: Vec<&str> = given.iter().map(String::as_str).collect();
            let asked = match given.split_first() {
                Some((&("ads" | "rpc" | "rap"), rest)) => rest,
                _ => &given[..],
            };
            is(asked, &["user", "group", "groupmember"], &VERBS) || matches!(asked.first(), Some(&("join" | "password")))
        }
        // Its requests are words of `-c`, one after another.
        "rpcclient" if !args.iter().any(|a| a.starts_with("-c") || a.starts_with("--comm")) => args.last().is_some_and(|server| !server.starts_with('-')),
        "rpcclient" => args.iter().flat_map(|a| a.split([' ', ';'])).any(|w| matches!(w, "createdomuser" | "deletedomuser" | "createdomgroup" | "deletedomgroup" | "setuserinfo" | "setuserinfo2" | "chgpasswd" | "chgpasswd2" | "chgpasswd3")),
        "samba-tool" => {
            const VERBS: [&str; 14] = ["add", "create", "delete", "setpassword", "edit", "enable", "disable", "rename", "move", "addmembers", "removemembers", "setexpiry", "setprimarygroup", "addunixattrs"];
            let given = operands(args, "HUsdkW", &["--URL", "--username", "--configfile", "--debuglevel", "--password"]);
            is(&given, &["user", "group", "computer"], &VERBS) || is(&given, &["domain"], &["join"])
        }
        // The accounts a server of Samba's own keeps.
        "smbpasswd" => options(args, "cDrRUw").iter().any(|(l, _)| "axde".contains(*l)),
        "pdbedit" => options(args, "bcCDfhIiMNpPSuUeg").iter().any(|(l, _)| "axr".contains(*l)),
        "adcli" => args.iter().find(|a| !a.starts_with('-')).is_some_and(|a| {
            a == "join" || ["create-", "delete-", "add-", "remove-", "reset-", "preset-", "passwd-"].iter().any(|v| a.starts_with(v))
        }),
        "realm" => args.iter().find(|a| !a.starts_with('-')).is_some_and(|a| a == "join"),
        n if is_kadmin(n) => {
            const READS: [&str; 21] = [
                "get", "list", "check", "help", "privileges", "password-quality", "getprinc", "get_principal", "getprincs", "get_principals", "listprincs", "list_principals", "getpol", "get_policy", "getpols", "get_policies", "listpols",
                "list_policies", "getprivs", "get_privs", "?",
            ];
            // MIT's is given its request by `-q`, and either as its last words.
            let takes = "rpqsctxwdKae";
            let query = options(args, takes).into_iter().find(|(l, _)| *l == 'q').map(|(_, v)| v);
            let asked = query.or_else(|| operands(args, takes, &["--principal", "--keytab", "--config-file", "--key-file", "--realm", "--admin-server", "--server-port"]).first().copied());
            !args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "-v" | "--version")) && !asked.and_then(|q| q.split_whitespace().next()).is_some_and(|verb| READS.contains(&verb))
        }
        // `-n` only shows what it would do, and `-VV` its version.
        "ldapadd" | "ldapmodify" | "ldappasswd" => {
            let given = options(args, if name == "ldappasswd" { "dDwyHhpPeEOUYRXfoastT" } else { "dDwyHhpPeEOUYRXfoS" });
            !given.iter().any(|(l, _)| *l == 'n') && given.iter().filter(|(l, _)| *l == 'V').count() < 2
        }
        "ipa" => args.iter().find(|a| !a.starts_with('-')).is_some_and(|a| {
            const VERBS: [&str; 10] = ["add", "mod", "del", "undel", "enable", "disable", "activate", "stage", "add-member", "remove-member"];
            a == "passwd" || ["user-", "stageuser-", "group-", "host-", "service-", "role-"].iter().any(|k| a.strip_prefix(k).is_some_and(|v| VERBS.contains(&v)))
        }),
        // macOS's, which makes the Mac an account of its own there.
        "dsconfigad" => args.iter().any(|a| a.eq_ignore_ascii_case("-add")),
        "bloodyAD" | "bloodyad" | "bloodyAD.py" => args.windows(2).any(|w| matches!(w[0].as_str(), "add" | "set" | "remove") && matches!(w[1].as_str(), "user" | "computer" | "groupMember" | "password" | "object" | "shadowCredentials" | "uac")),
        n if adds_to_a_domain(n) => args.iter().any(|a| !a.starts_with('-')),
        _ => false,
    }
}

/// Whether one of the two best known guessers of sign-ins is given names or
/// passwords to try. Each has the name of a web framework's or an identity
/// server's own command too, which takes neither.
fn guesses_a_sign_in(name: &str, args: &[String]) -> bool {
    match name {
        "hydra" => {
            const SERVERS: [&str; 15] = ["serve", "token", "create", "get", "list", "update", "delete", "import", "introspect", "janitor", "keys", "clients", "migrate", "perform", "revoke"];
            !args.first().is_some_and(|a| SERVERS.contains(&a.as_str())) && options(args, "eglLpPobMCtTmwWscx").iter().any(|(l, _)| "lLpPCxR".contains(*l))
        }
        "medusa" => args.first().is_some_and(|a| a.starts_with('-')) && options(args, "hHuUpPCMmOefrTtLR").iter().any(|(l, _)| *l == 'M'),
        _ => false,
    }
}

/// What `systemd-inhibit` and GNOME's own keep the machine from while the
/// command they are given runs: `--what sleep:idle`. Nothing where they are
/// given none, which lists what does so now.
fn inhibits<'a>(args: &'a [String], option: &str, unless: &'a str) -> &'a str {
    let (mut what, mut alone) = (unless, false);
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        if a == "--" {
            alone |= it.next().is_some();
            break;
        }
        if !a.starts_with('-') {
            return what;
        }
        let (name, value) = a.split_once('=').map_or((a, None), |(n, v)| (n, Some(v)));
        let value = value.or_else(|| if matches!(name, "--no-pager" | "--no-legend" | "--no-ask-password" | "--inhibit-only") || !name.starts_with("--") { None } else { it.next() });
        match (name, value) {
            ("-h" | "-l" | "--list" | "--help" | "--version", _) => return "",
            // The machine waits a few seconds at most.
            ("--mode", Some(mode)) if mode.starts_with("delay") => return "",
            // GNOME's holds on with no command to wait for.
            ("--inhibit-only", _) => alone = true,
            (n, Some(v)) if n == option => what = v,
            _ => {}
        }
    }
    if alone { what } else { "" }
}

/// Whether Linux is kept from sleeping, or from locking when left alone, by a
/// command that changes or holds it. A program that only keeps the screen from
/// going idle while it works is left out, as a coding agent does so itself.
fn keeps_awake(name: &str, args: &[String]) -> bool {
    let more_than_idle = |what: &str| what.split(':').any(|w| !matches!(w, "" | "idle"));
    // `KEY` of GNOME's settings, in a schema's name or a path of dconf's.
    let a_setting = |place: &str, key: &str| {
        place.to_ascii_lowercase().trim_end_matches('/').rsplit(['.', '/']).next().is_some_and(|s| matches!(s, "session" | "screensaver" | "power")) && ["idle-", "sleep-", "lock-", "lid-close-"].iter().any(|k| key.starts_with(k))
    };
    match name {
        "systemctl" => systemctl_words(args).split_first().is_some_and(|(verb, units)| {
            const SLEEPS: [&str; 5] = ["sleep", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate"];
            let sleeps = |u: &str| u.strip_suffix(".target").or_else(|| u.strip_prefix("systemd-")?.strip_suffix(".service")).is_some_and(|u| SLEEPS.contains(&u));
            matches!(*verb, "mask" | "stop" | "disable") && units.iter().any(|u| sleeps(u))
        }),
        "systemd-inhibit" => more_than_idle(inhibits(args, "--what", "idle:sleep:shutdown")),
        "gnome-session-inhibit" => more_than_idle(inhibits(args, "--inhibit", "idle")),
        "gsettings" => match &operands(args, "", &["--schemadir"])[..] {
            ["set", schema, key, ..] => a_setting(schema.split(':').next().unwrap_or_default(), key),
            _ => false,
        },
        "dconf" => match &operands(args, "", &[])[..] {
            ["write", path, ..] => path.rsplit_once('/').is_some_and(|(place, key)| a_setting(place, key)),
            _ => false,
        },
        "xset" => args.iter().any(|a| a == "-dpms") || args.windows(2).any(|w| w[0] == "s" && matches!(w[1].as_str(), "off" | "0" | "noblank")),
        _ => false,
    }
}

/// Well-known security programs, by a word of their units', jobs' and
/// processes' names, in lower case and with `-` for what is no letter or digit.
/// One that ends in `*` is the start of a longer word too; the others are words
/// with another use.
const SECURITY: [&str; 50] = [
    "aliyundun*", "apparmor", "auditbeat", "auditd", "blockblock*", "carbonblack*", "cbagentd", "cbdaemon", "cbosxsensorservice*", "clamav*", "clamd", "clamonacc", "crowdsec*", "crowdstrike*", "elastic-agent", "elastic-endpoint",
    "eset", "fail2ban*", "falco-bpf", "falco-kmod", "falco-modern-bpf", "falcon-sensor*", "falcond", "freshclam", "google-santa*", "jamf-protect*", "jamfprotect*", "little-snitch", "littlesnitch*", "malwarebytes*", "mdatp*",
    "microsoft-defender", "northpolesec-santa*", "objective-see*", "osquery*", "ossec*", "ransomwhere", "reikey", "rkhunter", "santad", "sentinelagent*", "sentineld*", "sentinelone*", "snort", "sophos*", "suricata*", "tetragon", "wazuh*", "wdavdaemon*", "xprotect*",
];

/// And those whose name is an everyday word, which a project may have: each
/// counts only as the whole of what is named.
const EVERYDAY: [&str; 5] = ["aegis", "falco", "lulu", "oversight", "santa"];

/// Whether `text` names one of them.
fn names_security(text: &str) -> bool {
    let spread: String = start_of(text).chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let word = |c: Option<u8>| c.is_some_and(|c| c != b'-');
    SECURITY.iter().any(|s| {
        let (name, longer) = s.strip_suffix('*').map_or((*s, false), |n| (n, true));
        spread.match_indices(name).any(|(at, _)| !word(at.checked_sub(1).map(|b| spread.as_bytes()[b])) && (longer || !word(spread.as_bytes().get(at + name.len()).copied())))
    }) || is_everyday(text)
}

/// Whether `text` is the name of one of [`EVERYDAY`]: alone, as a unit, or as a
/// program's path from `/`, with arguments after it or not.
fn is_everyday(text: &str) -> bool {
    let text = text.trim_start_matches('^').trim_end_matches('$');
    let program = if text.starts_with('/') { text.split(' ').next().map_or("", last) } else { text };
    let name = program.strip_suffix(".service").unwrap_or(program);
    EVERYDAY.iter().any(|e| name.eq_ignore_ascii_case(e))
}

/// What a word says of a signal, if it names one: whether it ends or pauses
/// what it is sent to, and does not have it read its settings again.
fn ends(signal: &str) -> Option<bool> {
    let name = signal.to_ascii_uppercase();
    match name.strip_prefix("SIG").unwrap_or(&name) {
        "0" | "1" | "HUP" | "USR1" | "USR2" | "CONT" | "WINCH" | "URG" | "INFO" => Some(false),
        "INT" | "QUIT" | "ABRT" | "KILL" | "TERM" | "STOP" | "TSTP" | "SEGV" | "TRAP" | "ILL" | "BUS" | "FPE" | "PIPE" | "ALRM" => Some(true),
        n => (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(true),
    }
}

/// What the signal among `args` does, as [`ends`] says it, if one is given:
/// by `--signal`, as `-KILL`, or after `-s` where that is a signal's.
fn signal(args: &[String], by_s: bool) -> Option<Option<bool>> {
    args.iter().enumerate().find_map(|(i, a)| match a.as_str() {
        "-s" if !by_s => None,
        "-s" | "--signal" => Some(args.get(i + 1).and_then(|s| ends(s))),
        a => [a.strip_prefix("--signal="), a.strip_prefix("-s").filter(|_| by_s), a.strip_prefix('-')].into_iter().flatten().find_map(ends).map(Some),
    })
}

/// Whether `pkill` or `killall` ends a security program. Linux's `pkill` is a
/// link to `pgrep`, and on macOS the two are one file.
fn kills_one(started: &str, name: &str, args: &[String]) -> bool {
    match name {
        "pgrep" if started != "pkill" => return false,
        "pkill" if started == "pgrep" => return false,
        _ => {}
    }
    // `pkill -s` takes a session. macOS's `killall -s` and `-d` take no signal,
    // and only show, and `-l` lists the signals there are.
    let signal = signal(args, name == "killall");
    let shows = matches!(signal, Some(None)) || (name == "killall" && args.iter().any(|a| matches!(a.as_str(), "-d" | "-l" | "--list")));
    !shows && signal.flatten() != Some(false) && args.iter().any(|a| !a.starts_with('-') && names_security(a))
}

fn stops_security(name: &str, started: &str, args: &[String]) -> bool {
    match name {
        "systemctl" => systemctl_words(args).split_first().is_some_and(|(verb, units)| (matches!(*verb, "stop" | "disable" | "mask") || (*verb == "kill" && signal(args, true).flatten() != Some(false))) && units.iter().any(|u| names_security(u))),
        "service" | "rc-service" => matches!(&operands(args, "", &[])[..], [unit, "stop" | "force-stop" | "zap", ..] if names_security(last(unit))),
        "launchctl" => args.split_first().is_some_and(|(verb, on)| match verb.as_str() {
            "bootout" | "disable" | "remove" | "unload" | "stop" => on.iter().any(|t| names_security(t)),
            "kill" => on.split_first().is_some_and(|(signal, on)| ends(signal) != Some(false) && on.iter().any(|t| names_security(t))),
            _ => false,
        }),
        "pkill" | "pgrep" | "killall" => kills_one(started, name, args),
        _ => false,
    }
}

/// Whether what programs started later are given is a variable the loader takes
/// code from, or the folders programs are looked for in.
fn sets_what_others_load(name: &str, args: &[String]) -> bool {
    let loads = |v: &str| matches!(v.split('=').next(), Some("LD_PRELOAD" | "LD_LIBRARY_PATH" | "LD_AUDIT" | "PATH"));
    match name {
        "systemctl" => match &systemctl_words(args)[..] {
            ["set-environment", set @ ..] => set.iter().any(|v| loads(v)),
            // With none named, every variable of its own.
            ["import-environment", given @ ..] => given.is_empty() || given.iter().any(|v| loads(v)),
            _ => false,
        },
        "dbus-update-activation-environment" => args.iter().any(|a| a == "--all" || loads(a)),
        _ => false,
    }
}

/// Whether a program of this name has arguments worth reading here.
pub(super) fn by_arguments(name: &str) -> bool {
    matches!(name, "net" | "rpcclient" | "smbpasswd" | "pdbedit" | "dbus-update-activation-environment" | "samba-tool" | "adcli" | "realm" | "ldapadd" | "ldapmodify" | "ldappasswd" | "ipa" | "dsconfigad" | "hydra" | "medusa")
        || matches!(name, "systemd-inhibit" | "gnome-session-inhibit" | "gsettings" | "dconf" | "xset" | "service" | "rc-service" | "pkill" | "pgrep" | "killall")
        || is_kadmin(name)
        || adds_to_a_domain(name)
}

/// Each kind here that a command is.
pub(super) fn kinds(name: &str, started: &str, args: &[String]) -> impl Iterator<Item = Class> {
    [
        (Class::DirectoryAccount, changes_a_directory(name, args)),
        (Class::Guesser, guesses_a_sign_in(name, args)),
        (Class::SleepChanged, keeps_awake(name, args)),
        // The audit's own service stopped is a change of the audit.
        (Class::SecurityStopped, stops_security(name, started, args) && !changes_the_audit(name, args)),
        (Class::EnvironmentSet, sets_what_others_load(name, args)),
    ]
    .into_iter()
    .filter_map(|(class, is)| is.then_some(class))
}

#[cfg(test)]
mod tests {
    use super::super::tests::each_is;
    use super::super::{Ran, kinds_of};
    use super::*;

    /// T1136.002: an account made or changed in a directory over the network.
    #[test]
    fn a_directory_asked_for_an_account_is_told() {
        each_is(
            Class::DirectoryAccount,
            &[
                &["net", "ads", "user", "add", "x", "-U", "admin"],
                &["net", "-U", "admin%x", "rpc", "user", "add", "x"],
                &["net", "-S", "dc", "user", "add", "x"],
                &["net", "rpc", "group", "addmem", "Domain Admins", "x"],
                &["net", "ads", "join", "-k"],
                &["net", "ADS", "USER", "ADD", "x"],
                &["net", "ads", "JOIN"],
                &["net", "rap", "user", "add", "x"],
                &["net", "-A", "auth", "rpc", "user", "add", "x"],
                &["net", "--authentication-file", "auth", "rpc", "user", "delete", "x"],
                &["rpcclient", "-U", "admin", "dc"],
                &["samba-tool", "domain", "join", "x.test", "MEMBER"],
                &["smbpasswd", "-a", "x"],
                &["smbpasswd", "-s", "-a", "x"],
                &["smbpasswd", "-sa", "x"],
                &["pdbedit", "-m", "-a", "-u", "x"],
                &["pdbedit", "-a", "-u", "x"],
                &["rpcclient", "-U", "admin", "-c", "createdomuser x; setuserinfo2 x 24 y", "dc"],
                &["samba-tool", "user", "create", "x"],
                &["samba-tool", "-H", "ldap://dc", "group", "addmembers", "Domain Admins", "x"],
                &["adcli", "create-user", "x"],
                &["adcli", "--verbose", "join", "x.test"],
                &["realm", "join", "x.test"],
                &["realm", "-v", "join", "-U", "admin", "x.test"],
                &["kadmin", "-p", "admin", "-q", "addprinc -randkey x"],
                &["kadmin", "-padmin", "-qank x"],
                &["kadmin", "add", "--random-key", "x"],
                &["kadmin", "--principal", "admin", "passwd", "x"],
                &["kadmin"],
                &["kadmin.local", "-q", "cpw x"],
                &["ldapadd", "-x", "-H", "ldap://x.test", "-D", "cn=admin", "-f", "x.ldif"],
                &["ldapmodify", "-h", "x.test"],
                &["ldapmodify", "-a", "-v", "-f", "x.ldif"],
                &["ldappasswd", "-a", "-n", "uid=x"],
                &["ipa", "user-add", "x"],
                &["ipa", "-v", "group-add-member", "admins", "--users=x"],
                &["dsconfigad", "-add", "x.test", "-username", "admin"],
            ],
            &[
                &["net", "ads", "info"],
                &["net", "rpc", "user"],
                &["net", "ads", "user", "info", "add"],
                &["net", "rap", "user"],
                &["rpcclient", "-U", "admin", "-c", "enumdomusers", "dc"],
                &["rpcclient", "--help"],
                &["samba-tool", "domain", "info", "dc"],
                &["smbpasswd"],
                &["smbpasswd", "-r", "dc"],
                &["pdbedit", "-L", "-v"],
                &["samba-tool", "user", "list"],
                &["samba-tool", "user", "show", "create"],
                &["adcli", "info", "x.test"],
                &["adcli", "testjoin"],
                &["realm", "list"],
                &["realm", "discover", "join"],
                &["kadmin", "-p", "admin", "-q", "listprincs"],
                &["kadmin", "-l", "get", "add"],
                &["kadmin", "--help"],
                &["ldapadd", "-n", "-f", "x.ldif"],
                &["ldapmodify", "-a", "-n", "-f", "x.ldif"],
                &["ldapadd", "-VV"],
                &["ldapsearch", "-x", "-H", "ldap://x.test"],
                &["ipa", "user-find", "x"],
                &["ipa", "user-show", "user-add"],
                &["dsconfigad", "-show"],
                &["kinit", "admin"],
            ],
        );
    }

    /// The tools among them, and `service`, that are an interpreter's scripts.
    #[test]
    fn a_script_of_such_a_name_is_told_by_its_own_name() {
        for (path, script, line, want) in [
            ("/usr/bin/python3.12", "/usr/bin/samba-tool", &["python3", "/usr/bin/samba-tool", "user", "create", "x"][..], Some(Class::DirectoryAccount)),
            ("/usr/bin/python3.12", "/usr/bin/ipa", &["python3", "-sP", "/usr/bin/ipa", "user-add", "x"], Some(Class::DirectoryAccount)),
            ("/usr/bin/python3.12", "/opt/x/addcomputer.py", &["python3", "/opt/x/addcomputer.py", "x.test/dev"], Some(Class::DirectoryAccount)),
            ("/usr/bin/python3.12", "/opt/x/bloodyAD", &["python3", "/opt/x/bloodyAD", "--host", "dc", "add", "user", "x", "y"], Some(Class::DirectoryAccount)),
            ("/usr/bin/dash", "/usr/sbin/service", &["/bin/sh", "/usr/sbin/service", "falco", "stop"], Some(Class::SecurityStopped)),
            ("/usr/bin/python3.12", "/usr/bin/samba-tool", &["python3", "/usr/bin/samba-tool", "user", "list"], None),
            ("/usr/bin/python3.12", "/opt/x/addcomputer.py", &["python3", "/opt/x/addcomputer.py", "--help"], None),
            ("/usr/bin/dash", "/usr/sbin/service", &["/bin/sh", "/usr/sbin/service", "falco", "status"], None),
            ("/usr/bin/dash", "/usr/sbin/service", &["/bin/sh", "/usr/sbin/service", "postgresql", "stop"], None),
            ("/usr/bin/dash", "/home/dev/service", &["/bin/sh", "/home/dev/service", "falco", "stop"], None),
        ] {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            assert_eq!(kinds_of(&Ran { path, args: &args, script: Some(script), history_off: false }), Vec::from_iter(want), "{line:?}");
        }
    }

    /// T1110.001, T1110.003 and T1110.004: sign-ins guessed by the two tools
    /// whose names other programs have.
    #[test]
    fn a_guesser_of_sign_ins_is_told_and_its_namesakes_are_not() {
        each_is(
            Class::Guesser,
            &[
                &["hydra", "-l", "root", "-P", "words.txt", "ssh://x.test"],
                &["hydra", "-Lusers", "-pPassw0rd", "x.test", "ssh"],
                &["hydra", "-V", "-C", "pairs.txt", "ftp://x.test"],
                &["hydra", "-fVl", "root", "-P", "words.txt", "ssh://x.test"],
                &["hydra", "x.test", "-l", "root", "-p", "x", "ssh"],
                &["medusa", "-h", "x.test", "-u", "root", "-P", "words.txt", "-M", "ssh"],
            ],
            &[
                &["hydra", "serve", "all", "-c", "hydra.yml", "--dev"],
                &["hydra", "create", "client", "--endpoint", "http://127.0.0.1:4445"],
                &["hydra", "-h"],
                &["hydra", "token", "user", "-p", "9010"],
                &["medusa", "start", "-M"],
                &["medusa", "develop"],
                &["medusa", "fuzz", "--config", "medusa.json"],
                &["medusa", "-d"],
            ],
        );
    }

    /// T1653: Linux kept from sleeping, or from locking when it is left alone.
    #[test]
    fn linux_kept_awake_is_told() {
        each_is(
            Class::SleepChanged,
            &[
                &["systemctl", "mask", "sleep.target", "suspend.target"],
                &["systemctl", "--now", "disable", "hibernate.target"],
                &["systemctl", "stop", "systemd-suspend.service"],
                &["systemd-inhibit", "sleep", "9"],
                &["systemd-inhibit", "--no-ask-password", "sleep", "9"],
                &["gnome-session-inhibit", "--inhibit", "suspend", "--inhibit-only"],
                &["systemd-inhibit", "--what=sleep", "make"],
                &["systemd-inhibit", "--who", "x", "--what", "idle:sleep", "--", "make"],
                &["gnome-session-inhibit", "--inhibit", "suspend", "make"],
                &["gsettings", "set", "org.gnome.desktop.session", "idle-delay", "0"],
                &["gsettings", "set", "org.gnome.desktop.screensaver", "lock-enabled", "false"],
                &["gsettings", "--schemadir", "x", "set", "org.gnome.settings-daemon.plugins.power", "sleep-inactive-ac-type", "nothing"],
                &["dconf", "write", "/org/gnome/desktop/session/idle-delay", "uint32 0"],
                &["xset", "s", "off"],
                &["xset", "s", "0", "0", "-dpms"],
            ],
            &[
                &["systemctl", "status", "sleep.target"],
                &["systemctl", "unmask", "sleep.target"],
                &["systemctl", "stop", "sleep.service"],
                &["systemctl", "suspend"],
                &["systemd-inhibit", "--list"],
                &["systemd-inhibit"],
                &["systemd-inhibit", "-h"],
                &["systemd-inhibit", "--no-ask-password", "--list"],
                &["systemd-inhibit", "--json=short"],
                &["systemd-inhibit", "--what=sleep"],
                &["systemd-inhibit", "--what=idle", "--mode=block", "--who", "x", "--", "sleep", "9"],
                &["systemd-inhibit", "--mode=delay", "make"],
                &["systemd-inhibit", "--what=sleep", "--mode=delay", "make"],
                &["systemd-inhibit", "--what=idle", "make", "--what=sleep"],
                &["gnome-session-inhibit", "--inhibit", "idle", "make"],
                &["gnome-session-inhibit", "make"],
                &["gsettings", "get", "org.gnome.desktop.session", "idle-delay"],
                &["gsettings", "set", "org.gnome.desktop.interface", "color-scheme", "prefer-dark"],
                &["dconf", "read", "/org/gnome/desktop/session/idle-delay"],
                &["dconf", "write", "/org/gnome/desktop/interface/clock-format", "'24h'"],
                &["xset", "q"],
                &["xset", "r", "rate", "200", "30"],
            ],
        );
    }

    /// T1685: a security program of another maker's stopped, by each of the
    /// usual tools, and told once by this kind alone.
    #[test]
    fn a_security_program_stopped_is_told() {
        each_is(
            Class::SecurityStopped,
            &[
                &["systemctl", "stop", "falco"],
                &["systemctl", "stop", "falcon-sensor.service"],
                &["systemctl", "disable", "--now", "osqueryd"],
                &["systemctl", "mask", "auditd"],
                &["systemctl", "--no-block", "kill", "-s", "KILL", "wazuh-agent.service"],
                &["systemctl", "stop", "cron", "clamd@scan"],
                &["rc-service", "fail2ban", "stop"],
                &["service", "clamav-daemon", "stop"],
                &["launchctl", "bootout", "system/com.objective-see.lulu"],
                &["launchctl", "unload", "-w", "/Library/LaunchDaemons/com.google.santad.plist"],
                &["launchctl", "disable", "system/com.crowdstrike.falcon.UserAgent"],
                &["launchctl", "kill", "SIGKILL", "system/at.obdev.littlesnitch.daemon"],
                &["launchctl", "stop", "com.objective-see.blockblock"],
                &["pkill", "-9", "-f", "osqueryd"],
                &["pkill", "-u", "clamav"],
                &["pkill", "--signal", "STOP", "falco"],
                &["pkill", "--signal=KILL", "sentineld"],
                &["killall", "LuLu"],
                &["killall", "-KILL", "Little Snitch Agent"],
                &["killall", "-s", "KILL", "clamd"],
                &["killall", "-q", "BlockBlock Helper"],
                &["launchctl", "bootout", "system/com.jamf.protect.daemon"],
                &["launchctl", "bootout", "system/com.google.santa.daemon"],
                &["launchctl", "bootout", "system/com.northpolesec.santa.syncservice"],
                &["launchctl", "bootout", "system/com.northpolesec.santa.daemon"],
                &["systemctl", "kill", "falco-modern-bpf.service"],
                &["systemctl", "stop", "falco.service"],
                &["pkill", "-s", "0", "falco"],
                &["pkill", "-f", "santa"],
                &["pkill", "-f", "^/usr/bin/falco -c /etc/falco/falco.yaml"],
                &["pkill", "-f", "/Applications/LuLu.app/Contents/MacOS/LuLu"],
            ],
            &[
                &["systemctl", "stop", "postgresql"],
                &["systemctl", "status", "falco"],
                &["systemctl", "restart", "fail2ban"],
                &["systemctl", "enable", "--now", "auditd"],
                &["systemctl", "stop", "falcon-web", "redis-sentinel"],
                &["rc-service", "fail2ban", "status"],
                &["launchctl", "print", "system/com.objective-see.lulu"],
                &["launchctl", "kickstart", "-k", "system/com.google.santad"],
                &["launchctl", "kill", "SIGHUP", "system/com.google.santad"],
                &["pkill", "-HUP", "clamd"],
                &["pkill", "-0", "falco"],
                &["pkill", "-f", "falcon run"],
                &["pkill", "-f", "node oversight.js"],
                &["pkill", "-f", "santa/server.js"],
                &["pkill", "-f", "lulu serve"],
                &["pkill", "-f", "/home/dev/aegis/bin/web"],
                &["systemctl", "stop", "aegis-web"],
                &["systemctl", "kill", "-s", "HUP", "falco"],
                &["systemctl", "kill", "--signal=SIGUSR1", "falco"],
                &["systemctl", "kill", "-sHUP", "falco"],
                &["killall", "-l", "falco"],
                &["pkill", "-f", "vite"],
                &["pkill", "santander"],
                &["pgrep", "-f", "osqueryd"],
                &["killall", "-s", "LuLu"],
                &["killall", "-d", "LuLu"],
                &["killall", "node"],
            ],
        );
        let as_started = |path: &str, line: &[&str]| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            kinds_of(&Ran { path, args: &args, script: None, history_off: false })
        };
        assert_eq!(as_started("/usr/bin/pgrep", &["pkill", "falco"]), [Class::SecurityStopped], "a link to pgrep");
        assert_eq!(as_started("/usr/bin/pkill", &["pgrep", "falco"]), [], "one file, by the other name");
    }

    /// Every name is in the form it is looked for in.
    #[test]
    fn each_security_program_is_found_by_its_name() {
        for s in SECURITY {
            let name = s.trim_end_matches('*');
            assert!(names_security(name) && names_security(&format!("com.x.{name}.plist")), "{s}");
            assert_eq!(names_security(&format!("{name}x")), s.ends_with('*'), "{s}");
            assert!(!names_security(&format!("x{name}")), "{s}");
        }
        for s in EVERYDAY {
            assert!(names_security(s) && names_security(&format!("{s}.service")) && names_security(&format!("/opt/x/{s} --flag")), "{s}");
            assert!(!names_security(&format!("{s}-web")) && !names_security(&format!("node {s}")) && !names_security(&format!("/opt/{s}/x")), "{s}");
        }
    }

    /// T1574.006: a loader variable or the PATH given to what the service
    /// manager or the desktop starts later, and any other variable given so.
    #[test]
    fn a_loader_variable_set_for_later_programs_is_told() {
        each_is(
            Class::EnvironmentSet,
            &[
                &["systemctl", "--user", "set-environment", "LD_PRELOAD=/home/dev/x.so"],
                &["systemctl", "--user", "set-environment", "A=1", "PATH=/home/dev/x:/usr/bin"],
                &["systemctl", "--user", "import-environment", "DISPLAY", "LD_LIBRARY_PATH"],
                &["systemctl", "--user", "import-environment"],
                &["dbus-update-activation-environment", "--systemd", "LD_AUDIT=/home/dev/x.so"],
                &["dbus-update-activation-environment", "PATH"],
                &["dbus-update-activation-environment", "--systemd", "--all"],
            ],
            &[
                &["systemctl", "--user", "set-environment", "EDITOR=vi"],
                &["systemctl", "--user", "unset-environment", "LD_PRELOAD"],
                &["systemctl", "--user", "show-environment"],
                &["systemctl", "--user", "import-environment", "DISPLAY", "WAYLAND_DISPLAY"],
                &["dbus-update-activation-environment", "--systemd", "DISPLAY", "XAUTHORITY"],
                &["dbus-update-activation-environment", "MANPATH=/x"],
            ],
        );
    }
}
