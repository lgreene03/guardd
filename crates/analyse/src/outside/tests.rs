//! Synthetic logs of programs outside every session. "Report" is a step a
//! public account of a real incident describes; "tool" is what the tool is
//! known to do, from its documentation. The rule of each open is the one the
//! daemon's own function gives the path, and each system's log holds no more
//! than its daemon writes: Linux no program starts, users or signatures.

use model::{AgentKind, CodeInfo, ProcessToken, Users, Verdict};
use policy::Platform;

use super::*;
use crate::summary::tests::{proc, rec, tag};

const SYSTEMS: [Platform; 2] = [Platform::MacOs, Platform::Linux];

#[derive(Clone)]
struct Proc {
    path: String,
    token: ProcessToken,
    parent: ProcessToken,
    team: bool,
    platform: bool,
}

struct Log {
    system: Platform,
    ms: u64,
    pids: u32,
    records: Vec<Record>,
}

impl Log {
    fn new(system: Platform) -> Log {
        Log { system, ms: 0, pids: 1_000, records: Vec::new() }
    }

    fn mac(&self) -> bool {
        self.system == Platform::MacOs
    }

    fn pick<'a>(&self, mac: &'a str, linux: &'a str) -> &'a str {
        if self.mac() { mac } else { linux }
    }

    fn init(&self) -> Proc {
        let token = ProcessToken::for_test(1, 1);
        Proc { path: self.pick("/sbin/launchd", "/usr/lib/systemd/systemd").into(), token, parent: token, team: false, platform: true }
    }

    fn wait(&mut self, seconds: u64) {
        self.ms += seconds * 1000;
    }

    fn push(&mut self, by: &Proc, mut r: Record) {
        let (s, ms) = (self.ms / 1000, self.ms % 1000);
        r.ts = format!("2026-11-{:02}T{:02}:{:02}:{:02}.{ms:03}000Z", 21 + s / 86_400, s / 3600 % 24, s / 60 % 60, s % 60);
        r.seq = self.records.len() as u64;
        r.actor = self.info(by);
        r.parent_token = Some(by.parent);
        if !self.mac() {
            r.msg_version = 0;
        }
        self.ms += 20;
        assert_eq!(r.validate(), Ok(()), "{r:?}");
        self.records.push(r);
    }

    fn info(&self, p: &Proc) -> model::ProcessInfo {
        let mut i = proc(&p.path);
        (i.pid, i.token) = (p.token.key.pid, p.token);
        if self.mac() {
            i.team_id = p.team.then(|| "ABCDE12345".into());
            i.code = Some(CodeInfo { cdhash: "0".repeat(40), platform: p.platform, cs_flags: 0x2000_0001 });
        } else {
            i.token.users = Users::default();
        }
        i
    }

    /// `parent` starts `path`: a fork and an exec, which only a Mac's log
    /// holds, and only at the level `all`.
    fn start(&mut self, parent: &Proc, path: &str) -> Proc {
        self.pids += 1;
        let mut child = Proc { path: parent.path.clone(), token: ProcessToken::for_test(self.pids, 1), parent: parent.token, team: false, platform: false };
        child.token.users = parent.token.users;
        if self.mac() {
            let fork = rec(None, 0, EventKind::NotifyFork, Target::Process(self.info(&child)));
            self.push(parent, fork);
        }
        let before = child.clone();
        child.path = path.into();
        child.token.key.generation = 2;
        child.platform = ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/System/"].iter().any(|p| path.starts_with(p));
        child.team = path.starts_with("/Applications/");
        if self.mac() {
            let mut exec = rec(None, 0, EventKind::AuthExec, Target::Process(self.info(&child)));
            exec.would = Verdict::Log;
            self.push(&before, exec);
        }
        child
    }

    /// A shell in a terminal the developer has open.
    fn terminal(&mut self) -> Proc {
        let init = self.init();
        let terminal = self.start(&init, self.pick("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "/usr/libexec/gnome-terminal-server"));
        self.start(&terminal, self.pick("/bin/zsh", "/usr/bin/bash"))
    }

    fn act(&mut self, by: &Proc, event: EventKind, what: What) {
        let home = self.pick("/Users/dev", "/home/dev");
        let path = format!("{home}/{}", what.path(self.system));
        let target = if event == EventKind::AuthOpen {
            Target::File { path: path.clone(), alias_of: None }
        } else {
            Target::Move { source: path.clone(), destination: "/private/tmp/x".into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false }
        };
        let mut r = rec(None, 0, event, target);
        let d = policy::decide_open_on(self.system, &path, None, &policy::Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some(what.rule())), "{path}");
        r.rule = d.rule.map(str::to_owned);
        self.push(by, r);
    }

    fn open(&mut self, by: &Proc, what: &[What]) {
        for w in what {
            self.act(by, EventKind::AuthOpen, *w);
        }
    }

    /// `parent` runs `path`, which opens `what`.
    fn run(&mut self, parent: &Proc, path: &str, what: &[What]) {
        let p = self.start(parent, path);
        self.open(&p, what);
    }

    fn tool(&self, name: &str) -> String {
        format!("{}/{name}", self.pick("/opt/homebrew/bin", "/usr/bin"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum What {
    Ssh,
    Browser,
    Wallet,
    Passwords,
    Keyring,
    Aws,
    GitHub,
    Git,
    Npm,
    Cargo,
    PyPi,
    Kube,
    Docker,
    Gcloud,
    Azure,
    Codex,
    Netrc,
}
use What::*;

const EVERY: [What; 17] = [Ssh, Browser, Wallet, Passwords, Keyring, Aws, GitHub, Git, Npm, Cargo, PyPi, Kube, Docker, Gcloud, Azure, Codex, Netrc];

impl What {
    fn path(self, system: Platform) -> &'static str {
        let mac = system == Platform::MacOs;
        match self {
            Ssh => ".ssh/id_ed25519",
            Browser if mac => "Library/Application Support/Google/Chrome/Default/Login Data",
            Browser => ".config/google-chrome/Default/Login Data",
            Wallet if mac => "Library/Application Support/Exodus/exodus.wallet/seed.seco",
            Wallet => ".electrum/wallets/default_wallet",
            Passwords => "Documents/passwords.kdbx",
            Keyring if mac => "Library/Keychains/login.keychain-db",
            Keyring => ".local/share/keyrings/login.keyring",
            Aws => ".aws/credentials",
            GitHub => ".config/gh/hosts.yml",
            Git => ".git-credentials",
            Npm => ".npmrc",
            Cargo => ".cargo/credentials.toml",
            PyPi => ".pypirc",
            Kube => ".kube/config",
            Docker => ".docker/config.json",
            Gcloud => ".config/gcloud/credentials.db",
            Azure => ".azure/msal_token_cache.json",
            Codex => ".codex/auth.json",
            Netrc => ".netrc",
        }
    }

    fn rule(self) -> &'static str {
        match self {
            Ssh => "R-002",
            Browser => "R-005",
            Wallet | Passwords => "R-019",
            Keyring => "R-020",
            Aws => "R-001",
            GitHub | Git => "R-004",
            Npm => "R-003",
            Cargo | PyPi => "R-010",
            Kube | Docker | Gcloud | Azure => "R-015",
            Codex => "R-011",
            Netrc => "R-009",
        }
    }
}

fn sweeps(records: &[Record]) -> Vec<Sweep> {
    let mut o = Outside::default();
    let mut out: Vec<Sweep> = records.iter().flat_map(|r| o.feed(r)).collect();
    out.extend(o.settle(None));
    out
}

type Piece = (&'static str, fn(&mut Log));

/// A log of `piece`, and on a Mac the same at the level `decisions`, which
/// holds no program starts.
fn logs(piece: fn(&mut Log), system: Platform) -> Vec<(&'static str, Vec<Record>)> {
    let mut l = Log::new(system);
    piece(&mut l);
    let opens = l.records.iter().filter(|r| r.rule.is_some()).cloned().collect();
    if l.mac() { vec![("all", l.records), ("decisions", opens)] } else { vec![("any", opens)] }
}

fn table(pieces: &[Piece]) -> String {
    let mut lines = Vec::new();
    for (name, piece) in pieces {
        for system in SYSTEMS {
            for (level, records) in logs(*piece, system) {
                lines.push(format!("{name}, {system:?}, {level}: {}", sweeps(&records).len()));
            }
        }
    }
    lines.join("\n")
}

// The incidents.

/// Report: extensions of a taken-over account ran as the editor started them
/// and took browser data, wallets, the login keychain, cloud and SSH keys.
fn editor_extension(l: &mut Log) {
    let init = l.init();
    let app = l.start(&init, l.pick("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "/usr/share/code/code"));
    l.run(&app, l.pick("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "/usr/share/code/code"), &[Browser, Wallet, Keyring, Aws, Ssh]);
}

/// Report: a project's task ran on opening its folder, and JavaScript left
/// running took browser logins and wallets.
fn editor_task(l: &mut Log) {
    let init = l.init();
    let app = l.start(&init, l.pick("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "/usr/share/code/code"));
    let sh = l.start(&app, l.pick("/bin/sh", "/usr/bin/dash"));
    l.run(&sh, &l.tool("node"), &[Browser, Wallet, Keyring]);
}

/// Report: a look-alike npm package, as a program imported it, took npm
/// tokens and wallets.
fn npm_import(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, &l.tool("node"), &[Npm, Wallet]);
}

/// Report: a release of a Python package, on import or as Python started,
/// took SSH, cloud, cluster, git and wallet files.
fn python_import(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, l.pick("/opt/homebrew/Cellar/python@3.14/3.14.2/Frameworks/Python.framework/Versions/3.14/Resources/Python.app/Contents/MacOS/Python", "/usr/bin/python3.14"), &[Ssh, Aws, Gcloud, Kube, Git, Docker, Npm, Wallet]);
}

/// Report: a poisoned release of a scanner searched the machine for
/// credentials.
fn trusted_tool(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, &l.tool("trivy"), &[Ssh, Aws, Gcloud, Azure, Kube, Docker]);
}

/// Report: a skill's own step had the person run a command that fetched a
/// stealer, which took Keychain, browser and KeePass data.
fn fetched_stealer(l: &mut Log) {
    let sh = l.terminal();
    let bash = l.start(&sh, l.pick("/bin/bash", "/usr/bin/bash"));
    l.run(&bash, l.pick("/private/tmp/.x86", "/tmp/.x86"), &[Keyring, Browser, Passwords]);
}

/// Report: a pasted command ran AppleScript that took browser, wallet, SSH
/// and cloud data and opened the Keychain. On Linux, a shell would.
fn pasted_command(l: &mut Log) {
    let sh = l.terminal();
    let script = l.start(&sh, l.pick("/usr/bin/osascript", "/usr/bin/bash"));
    l.open(&script, &[Keyring, Browser, Wallet, Ssh, Aws]);
}

/// The same with the system's own programs, one for each file.
fn pasted_copies(l: &mut Log) {
    let sh = l.terminal();
    let bash = l.start(&sh, l.pick("/bin/bash", "/usr/bin/bash"));
    for (tool, what) in [("cat", Ssh), ("cp", Browser), ("cat", Aws), ("cp", Wallet)] {
        l.run(&bash, &format!("{}/{tool}", l.pick("/bin", "/usr/bin")), &[what]);
    }
}

/// Report: a gem's native build read 51 stores of credentials.
fn ruby_build(l: &mut Log) {
    let sh = l.terminal();
    let gem = l.start(&sh, &l.tool("ruby"));
    l.run(&gem, &l.tool("ruby"), &EVERY);
}

const INCIDENTS: [Piece; 9] = [
    ("editor extension", editor_extension),
    ("editor task", editor_task),
    ("npm import", npm_import),
    ("Python import", python_import),
    ("trusted tool", trusted_tool),
    ("fetched stealer", fetched_stealer),
    ("pasted command", pasted_command),
    ("pasted copies", pasted_copies),
    ("Ruby build", ruby_build),
];

// Ordinary work.

/// Tool: each reads its own; `gcloud` and `az` are Python.
fn tools_by_hand(l: &mut Log) {
    let sh = l.terminal();
    for _ in 0..3 {
        four_tools(l, &sh);
    }
}

fn four_tools(l: &mut Log, sh: &Proc) {
    for (tool, what) in [("aws", Aws), ("gh", GitHub), ("docker", Docker), ("kubectl", Kube), ("python3.13", Gcloud), ("python3.12", Azure), ("node", Npm), ("git", Git), ("ssh", Ssh), ("cargo", Cargo), ("codex", Codex)] {
        l.run(sh, &l.tool(tool), &[what]);
    }
}

fn script_of_tools(l: &mut Log) {
    let sh = l.terminal();
    let script = l.start(&sh, l.pick("/bin/bash", "/usr/bin/bash"));
    four_tools(l, &script);
}

/// Tool: `restic` or `borg` over the home folder each night.
fn nightly_backup(l: &mut Log) {
    let init = l.init();
    for _ in 0..5 {
        l.run(&init, &l.tool("restic"), &EVERY);
        l.wait(86_000);
    }
}

/// Tool: a backup program's own service, root's, from its maker.
fn backup_service(l: &mut Log) {
    let mut init = l.init();
    init.token.users = Users { auid: u32::MAX, asid: 100_000, ..Users::default() };
    for _ in 0..5 {
        l.run(&init, l.pick("/Library/Backblaze.bzpkg/bztransmit", "/usr/bin/restic"), &EVERY);
        l.wait(86_000);
    }
}

/// Tool: Spotlight's workers, Time Machine and Migration Assistant. On Linux
/// the desktop's indexer leaves hidden folders out.
fn the_systems_own(l: &mut Log) {
    let mut init = l.init();
    if !l.mac() {
        return;
    }
    l.run(&init, "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared", &EVERY);
    l.run(&init, "/System/Applications/Utilities/Migration Assistant.app/Contents/MacOS/Migration Assistant", &EVERY);
    init.token.users = Users { auid: u32::MAX, asid: 100_000, ..Users::default() };
    l.run(&init, "/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd", &EVERY);
}

/// Log: Guard's own command opens six kinds as it looks at the machine.
fn guard_itself(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, control::paths::GUARD, &EVERY);
}

/// Tool: a browser opens its logins, a wallet extension's storage and the
/// key to both, and on its first start another browser's logins.
fn browser(l: &mut Log) {
    let init = l.init();
    l.run(&init, l.pick("/Applications/Firefox.app/Contents/MacOS/firefox", "/usr/lib/firefox/firefox"), &[Browser, Wallet, Keyring]);
}

/// Tool: a password manager reads its own store, a browser's logins and SSH
/// keys as it takes them in.
fn password_import(l: &mut Log) {
    let init = l.init();
    l.run(&init, l.pick("/Applications/1Password.app/Contents/MacOS/1Password", "/opt/1Password/1password"), &[Passwords, Browser, Keyring, Ssh]);
}

/// Tool: a desktop's programs all start as the developer logs in, below one
/// parent on Linux.
fn login(l: &mut Log) {
    let init = l.init();
    let session = if l.mac() { init } else { l.start(&init, "/usr/lib/systemd/systemd") };
    browser(l);
    for (p, what) in [("google-chrome", &[Browser, Keyring][..]), ("code", &[Aws, Kube]), ("ssh-agent", &[Ssh]), ("docker", &[Docker]), ("gh", &[GitHub]), ("node", &[Npm]), ("1password", &[Passwords])] {
        l.run(&session, &format!("{}/{p}", l.pick("/Applications/App.app/Contents/MacOS", "/usr/bin")), what);
    }
}

/// Tool: extensions for clouds, containers and a coding agent share the
/// editor's one host.
fn editor_extensions(l: &mut Log) {
    let init = l.init();
    for _ in 0..3 {
        l.run(&init, l.pick("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "/usr/share/code/code"), &[Keyring, Aws, Kube, Docker, Codex, Netrc]);
        l.wait(900);
    }
}

/// Tool: start-up lines that put saved tokens in the environment.
fn shell_startup(l: &mut Log) {
    for _ in 0..3 {
        let sh = l.terminal();
        for (tool, what) in [("grep", Aws), ("sed", Npm), ("awk", GitHub)] {
            l.run(&sh, &format!("/usr/bin/{tool}"), &[what]);
        }
    }
}

/// Tool: a downloader that takes a browser's cookies, whose key is in the
/// keychain, and `.netrc`.
fn cookies_for_a_download(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, &l.tool("python3.14"), &[Browser, Keyring, Netrc]);
}

/// Tool: a deploy script by a cloud's, a cluster's and a registry's library.
fn deploy_by_libraries(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, &l.tool("python3.14"), &[Aws, Kube, Docker, PyPi, Netrc]);
}

/// The same that opens the SSH key itself, as some libraries do.
fn deploy_with_a_key(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, &l.tool("python3.14"), &[Aws, Kube, Docker, Ssh]);
}

/// Tool: an editor's search over the whole home folder.
fn search_the_home(l: &mut Log) {
    let init = l.init();
    let app = l.start(&init, l.pick("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "/usr/share/code/code"));
    l.run(&app, l.pick("/Applications/Visual Studio Code.app/Contents/Resources/app/node_modules/@vscode/ripgrep/bin/rg", "/usr/share/code/resources/app/node_modules/@vscode/ripgrep/bin/rg"), &EVERY);
}

/// Tool: a scanner for secrets run over the home folder, three times.
fn secret_scanner(l: &mut Log) {
    for _ in 0..3 {
        let sh = l.terminal();
        l.run(&sh, &l.tool("gitleaks"), &EVERY);
        l.wait(3_000);
    }
}

/// Tool: a dotfile manager takes in or compares what it keeps.
fn dotfile_manager(l: &mut Log) {
    for _ in 0..3 {
        let sh = l.terminal();
        l.run(&sh, &l.tool("chezmoi"), &[Ssh, Aws, Npm, Kube]);
        l.wait(3_000);
    }
}

/// Tool: the home folder copied to another machine.
fn copy_the_home(l: &mut Log) {
    let sh = l.terminal();
    l.run(&sh, "/usr/bin/rsync", &EVERY);
}

const ORDINARY: [Piece; 17] = [
    ("tools by hand", tools_by_hand),
    ("script of tools", script_of_tools),
    ("nightly backup", nightly_backup),
    ("backup service", backup_service),
    ("the system's own", the_systems_own),
    ("Guard itself", guard_itself),
    ("browser", browser),
    ("password import", password_import),
    ("login", login),
    ("editor extensions", editor_extensions),
    ("shell start-up", shell_startup),
    ("cookies for a download", cookies_for_a_download),
    ("deploy by libraries", deploy_by_libraries),
    ("deploy with a key", deploy_with_a_key),
    ("search the home", search_the_home),
    ("secret scanner", secret_scanner),
    ("dotfile manager", dotfile_manager),
];

#[test]
fn every_incident_is_told_once_on_both_systems_but_a_stealer_that_reads_as_a_browser_does() {
    let mut want = Vec::new();
    for (name, _) in INCIDENTS {
        for at in ["MacOs, all", "MacOs, decisions", "Linux, any"] {
            // Linux does not record who signed the stealer.
            want.push(format!("{name}, {at}: {}", u8::from((name, at) != ("fetched stealer", "Linux, any"))));
        }
    }
    assert_eq!(table(&INCIDENTS), want.join("\n"));
}

/// Ordinary work, with the false alarms there are held to this list.
#[test]
fn ordinary_work_outside_sessions_alerts_only_what_is_listed() {
    let false_alarms = ["nightly backup", "deploy with a key", "search the home", "secret scanner", "dotfile manager", "copy the home"];
    let mut pieces = ORDINARY.to_vec();
    pieces.push(("copy the home", copy_the_home));
    let mut want = Vec::new();
    for (name, _) in &pieces {
        for at in ["MacOs, all", "MacOs, decisions", "Linux, any"] {
            let alarm = false_alarms.contains(name) || (*name, at) == ("backup service", "Linux, any");
            want.push(format!("{name}, {at}: {}", u8::from(alarm)));
        }
    }
    assert_eq!(table(&pieces), want.join("\n"));
}

/// One program's opens, on `system`.
fn by(system: Platform, path: &str, what: &[What]) -> usize {
    let mut l = Log::new(system);
    let sh = l.terminal();
    l.run(&sh, path, what);
    sweeps(&l.records).len()
}

#[test]
fn how_many_kinds_are_too_many_depends_on_the_kinds_and_on_the_program() {
    for system in SYSTEMS {
        let (own, node, cat) = ("/Applications/App.app/Contents/MacOS/App", "/usr/local/bin/node", "/bin/cat");
        for p in [own, node, cat] {
            assert_eq!(by(system, p, &[Aws, Npm, GitHub]), 0, "{p}: three, none private");
            assert_eq!(by(system, p, &[Aws, Npm, GitHub, Docker]), 1, "{p}: four");
            assert_eq!(by(system, p, &[Aws, Ssh]), 0, "{p}: two, one private");
            assert_eq!(by(system, p, &[Aws, Ssh, Docker]), 1, "{p}: three, one private");
            assert_eq!(by(system, p, &[Docker, Kube, Gcloud, Azure]), 0, "{p}: one kind of tool");
            assert_eq!(by(system, p, &[Aws, Ssh, Netrc]), 0, "{p}: .netrc is not counted");
            assert_eq!(by(system, p, &[Aws, Ssh, Keyring]), 0, "{p}: nor the keychain without a store");
        }
        assert_eq!((by(system, own, &[Browser, Wallet]), by(system, node, &[Browser, Wallet]), by(system, cat, &[Browser, Wallet])), (0, 1, 0), "two stores");
        assert_eq!((by(system, own, &[Browser, Wallet, Ssh]), by(system, own, &[Browser, Wallet, Ssh, Aws])), (0, 1), "a browser's and an extension's are one");
        assert_eq!((by(system, node, &[Browser, Aws]), by(system, cat, &[Browser, Aws])), (1, 0), "a store and another");
        assert_eq!((by(system, node, &[Browser, Keyring]), by(system, cat, &[Browser, Keyring, Aws])), (0, 1), "the keychain with a store");
    }
}

/// A Mac's log says who signed a program: one that nobody did is held to what
/// an interpreter is, and one of Apple's is let be only where none can write.
#[test]
fn who_signed_a_program_and_where_it_is_decide_what_it_may_open() {
    let mac = |path, what: &[What]| by(Platform::MacOs, path, what);
    assert_eq!((mac("/Users/dev/.local/bin/x", &[Browser, Wallet]), by(Platform::Linux, "/home/dev/.local/bin/x", &[Browser, Wallet])), (1, 0));
    assert_eq!(mac("/usr/libexec/something", &EVERY), 0);
    // Apple's own that hand on any file, or run what they are given.
    for general in ["/usr/libexec/sftp-server", "/usr/libexec/sshd-session", "/usr/libexec/tftpd", "/usr/libexec/authopen", "/usr/libexec/PlistBuddy", "/usr/libexec/osaapplet", "/usr/sbin/httpd", "/usr/sbin/smbd", "/usr/sbin/ab", "/usr/sbin/cupsfilter", "/usr/sbin/uucico", "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"] {
        assert_eq!(mac(general, &EVERY), 1, "{general}");
    }
    for general in ["/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby", "/usr/bin/osascript", "/bin/cp", "/usr/bin/security"] {
        assert_eq!(mac(general, &EVERY), 1, "{general}");
    }
    assert_eq!(mac("/System/Volumes/Data/Users/dev/x", &EVERY), 1);
    // In the same place without Apple's signature, and on Linux.
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let mut p = l.start(&sh, "/usr/libexec/something");
    p.platform = false;
    l.open(&p, &EVERY);
    assert_eq!((sweeps(&l.records).len(), by(Platform::Linux, "/usr/libexec/something", &EVERY)), (1, 1));
    // As root by `sudo`, which keeps the login; as the developer with none;
    // and as a daemon of root's.
    for (euid, auid, want) in [(0, 501, 1), (501, u32::MAX, 1), (0, u32::MAX, 0)] {
        let mut l = Log::new(Platform::MacOs);
        let mut sh = l.terminal();
        (sh.token.users.euid, sh.token.users.auid) = (euid, auid);
        l.run(&sh, "/opt/homebrew/bin/restic", &EVERY);
        assert_eq!(sweeps(&l.records).len(), want, "{euid} {auid}");
    }
}

#[test]
fn only_what_was_read_outside_every_session_within_a_minute_counts() {
    let made = |change: &dyn Fn(&mut Record)| {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        l.run(&sh, "/usr/local/bin/node", &[Ssh, Aws, Npm]);
        l.records.iter_mut().filter(|r| r.rule.is_some()).for_each(change);
        sweeps(&l.records).len()
    };
    assert_eq!(made(&|_| {}), 1);
    assert_eq!(made(&|r| r.agent = Some(tag(AgentKind::ClaudeCode, "1.1"))), 0, "in a session");
    assert_eq!(made(&|r| (r.wrote, r.trunc) = (true, true)), 0, "emptied");
    assert_eq!(made(&|r| r.wrote = true), 1, "opened to write as well");
    assert_eq!(made(&|r| r.sent = Answer::Deny), 0, "refused");
    assert_eq!(made(&|r| r.rule = Some("R-025".into())), 0, "no credential");
    for (gap, want) in [(29, 1), (31, 0)] {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        let node = l.start(&sh, "/usr/local/bin/node");
        for w in [Ssh, Aws, Npm] {
            l.open(&node, &[w]);
            l.wait(gap);
        }
        assert_eq!(sweeps(&l.records).len(), want, "{gap} seconds apart");
    }
}

/// A clone, a hard link and a copy by a system program are reads too.
#[test]
fn a_clone_or_a_link_of_a_credential_counts_as_an_open() {
    for event in [EventKind::AuthClone, EventKind::AuthLink] {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        for w in [Ssh, Aws, Npm] {
            let cp = l.start(&sh, "/bin/cp");
            l.act(&cp, event, w);
        }
        assert_eq!(sweeps(&l.records).len(), 1, "{event:?}");
    }
}

/// Programs count together only below one that started them all, however far
/// down on a Mac, and only a parent's own children on Linux, whose log names
/// no grandparent.
#[test]
fn programs_count_together_below_the_one_that_started_them() {
    let run = |system, deep: bool| {
        let mut l = Log::new(system);
        let sh = l.terminal();
        for w in [Ssh, Aws, Npm] {
            let below = if deep { l.start(&sh, "/bin/sh") } else { sh.clone() };
            l.run(&below, "/bin/cat", &[w]);
        }
        sweeps(&l.records).len()
    };
    assert_eq!((run(Platform::MacOs, false), run(Platform::MacOs, true)), (1, 1));
    assert_eq!((run(Platform::Linux, false), run(Platform::Linux, true)), (1, 0));
    // Below a copy of the shell that ran no program of its own.
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for w in [Ssh, Aws, Npm] {
        l.pids += 1;
        let copy = Proc { token: ProcessToken::for_test(l.pids, 1), parent: sh.token, ..sh.clone() };
        let fork = rec(None, 0, EventKind::NotifyFork, Target::Process(l.info(&copy)));
        l.push(&sh, fork);
        l.run(&copy, "/bin/cat", &[w]);
    }
    assert_eq!(sweeps(&l.records).len(), 1);
    // Two terminals, which only the first process started.
    let mut l = Log::new(Platform::MacOs);
    for w in [Ssh, Aws, Npm] {
        let sh = l.terminal();
        l.run(&sh, "/bin/cat", &[w]);
    }
    assert_eq!(sweeps(&l.records).len(), 0);
}

/// One interpreter for each file: only a store among them is told of.
#[test]
fn several_interpreters_are_told_of_where_one_opened_a_store() {
    let run = |what: &[What]| {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        for w in what {
            l.run(&sh, "/usr/local/bin/node", &[*w]);
        }
        sweeps(&l.records).len()
    };
    assert_eq!((run(&[Ssh, Aws, Npm, GitHub, Docker]), run(&[Ssh, Aws, Browser]), run(&[Ssh, Aws, Npm, Browser])), (0, 0, 1));
}

/// The rest opened in the next seconds is named in the same alert, and the
/// alert waits for it no longer than that.
#[test]
fn an_alert_names_everything_opened_and_comes_once() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let node = l.start(&sh, "/usr/local/bin/node");
    l.open(&node, &[Ssh, Aws, Npm]);
    l.wait(5);
    l.open(&node, &[Browser]);
    let mut o = Outside::default();
    assert!(l.records.iter().all(|r| o.feed(r).is_empty()));
    assert_eq!(o.kept()[2], 1);
    let last = parse_ts(&l.records.last().unwrap().ts).unwrap();
    assert!(o.settle(Some(last)).is_empty());
    let told = o.settle(Some(last + GATHER_US));
    assert_eq!(told.iter().map(Sweep::phrases).collect::<Vec<_>>(), [["SSH keys", "browser logins", "AWS keys", "npm tokens"]]);
    assert!(o.settle(None).is_empty());
    // A clock set back does not hold it for ever.
    let mut o = Outside::default();
    l.records.iter().for_each(|r| assert!(o.feed(r).is_empty()));
    assert_eq!(o.settle(Some(last - 2 * GATHER_US)).len(), 1);
}

/// A program that does one thing is told of once while the analyser runs, one
/// that does what it is given again after a while, and both at once where a
/// new kind is opened.
#[test]
fn the_same_program_is_not_told_of_again_soon() {
    let run = |path: &str, gap: u64, then: &[What]| {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        for what in [&[Ssh, Aws, Npm][..], then] {
            l.run(&sh, path, what);
            l.wait(gap);
        }
        sweeps(&l.records).len()
    };
    let same = [Ssh, Aws, Npm];
    for (path, soon, later) in [("/opt/homebrew/bin/restic", 1, 1), ("/usr/local/bin/node", 1, 2), ("/bin/cat", 1, 2)] {
        assert_eq!((run(path, 300, &same), run(path, 700, &same), run(path, 300, &[Ssh, Aws, Codex])), (soon, later, 2), "{path}");
    }
}

/// Alerts are few in an hour, and those past it are counted.
#[test]
fn the_hours_allowance_holds_and_what_it_keeps_back_is_counted() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for i in 0..PER_HOUR + 3 {
        l.run(&sh, &format!("/Users/dev/bin/x{i}"), &[Ssh, Aws, Npm]);
        l.wait(100);
    }
    let mut o = Outside::default();
    let mut n = l.records.iter().map(|r| o.feed(r).len()).sum::<usize>();
    n += o.settle(None).len();
    assert_eq!((n, o.line()), (PER_HOUR, format!("outside sessions: alerts {PER_HOUR} capped 3 quiet 0")));
}

/// Opens of one kind without end push out no other kind, and nothing kept
/// grows past its bound.
#[test]
fn a_flood_of_one_kind_hides_no_sweep_and_what_is_kept_is_bounded() {
    let mut l = Log::new(Platform::MacOs);
    let init = l.init();
    let sh = l.terminal();
    let node = l.start(&sh, "/usr/local/bin/node");
    l.open(&node, &[Ssh, Aws]);
    for i in 0..600 {
        l.ms -= 60;
        let p = l.start(&init, &format!("/Users/dev/bin/{}{i}", "y".repeat(400)));
        l.open(&p, &[Codex]);
    }
    l.open(&node, &[Npm]);
    let mut o = Outside::default();
    let told: usize = l.records.iter().map(|r| o.feed(r).len()).sum::<usize>() + o.settle(None).len();
    assert_eq!((told, o.kept()[1]), (1, 256));
    let mut o = Outside::default();
    let mut l = Log::new(Platform::MacOs);
    for i in 0..6_000 {
        let sh = l.start(&init, &format!("/Users/dev/bin/{}{i}", "z".repeat(400)));
        l.ms -= 40;
        l.open(&sh, &[Ssh, Aws, Npm]);
        l.ms -= 60;
    }
    l.records.iter().for_each(|r| drop(o.feed(r)));
    assert_eq!(o.kept()[..3], [4_096, 256, 16]);
    assert!(o.kept()[3] <= 64 && o.kept()[4] == 64);
}

/// All that comes of `records`: the sweeps, and what is kept and counted.
fn outcome(records: &[Record]) -> (Vec<Sweep>, Outside) {
    let mut o = Outside::default();
    let mut out: Vec<Sweep> = records.iter().flat_map(|r| o.feed(r)).collect();
    out.extend(o.settle(None));
    (out, o)
}

fn counts(records: &[Record]) -> [u64; 3] {
    let (_, o) = outcome(records);
    [o.alerts, o.capped, o.quiet]
}

/// Many processes of one program take one place among those that wait, so
/// another's sweep still has one, and what they opened is all in one alert.
#[test]
fn many_processes_of_one_program_keep_no_other_from_being_told_of() {
    for system in SYSTEMS {
        let mut l = Log::new(system);
        let sh = l.terminal();
        for i in 0..40 {
            l.ms -= if i > 0 { 60 } else { 0 };
            l.run(&sh, &l.tool("node"), &[Ssh, Aws, if i == 30 { Codex } else { Npm }]);
            l.ms -= if l.mac() { 40 } else { 0 };
        }
        l.run(&sh, "/tmp/.x86", &[Ssh, Aws, Kube]);
        assert!(l.ms < 9_000, "within one wait: {}", l.ms);
        let (told, o) = outcome(&l.records);
        assert_eq!(told.iter().map(|s| Alert::new(s, State::Shadow, 1)).map(|a| (a.programs.join(" "), a.opened.len(), a.pids.len(), a.more_pids)).collect::<Vec<_>>(), [(l.tool("node"), 4, 8, 32), ("/tmp/.x86".into(), 3, 1, 0)], "{system:?}");
        // Each kind has its own evidence, the one that came late with it.
        let late = l.records.iter().find(|r| r.rule.as_deref() == Some(Codex.rule())).expect("a late kind").seq;
        let a = Alert::new(&told[0], State::Shadow, 1);
        assert_eq!((a.evidence.len(), a.evidence.iter().filter(|e| e.seq == late).count()), (4, 1), "{system:?}");
        assert_eq!(o.line(), "outside sessions: alerts 2 capped 0 quiet 0");
        // Told of already, its processes take no place at all.
        l.wait(30);
        for _ in 0..3 {
            l.run(&sh, &l.tool("node"), &[Ssh, Aws, Npm]);
        }
        let mut o = Outside::default();
        l.records.iter().for_each(|r| drop(o.feed(r)));
        assert_eq!((o.kept()[2], o.quiet), (0, 3), "{system:?}");
    }
}

/// An alert names the last processes, whatever ran before them, and says how
/// many more there were; one that opens another comes last again.
#[test]
fn an_alert_names_the_last_processes_and_counts_the_rest() {
    for system in SYSTEMS {
        let mut l = Log::new(system);
        let sh = l.terminal();
        for _ in 0..10 {
            l.run(&sh, &l.tool("node"), &[Ssh, Aws, Npm]);
        }
        l.run(&sh, &l.tool("node"), &[Ssh, Aws, Npm]);
        let last = l.records.last().unwrap().actor.pid;
        let of = |records: &[Record]| Alert::new(&sweeps(records)[0], State::Shadow, 1);
        let a = of(&l.records);
        assert_eq!((a.pids.len(), a.pids.last(), a.more_pids), (8, Some(&last), 3), "{system:?}");
        let mut order = a.pids.clone();
        order.sort_unstable();
        assert_eq!(a.pids, order, "in the order they came");
        for _ in 0..300 {
            l.run(&sh, &l.tool("node"), &[Ssh, Aws, Npm]);
            l.ms -= if l.mac() { 100 } else { 60 };
        }
        let a = of(&l.records);
        assert_eq!((a.pids.len(), a.pids.last(), a.more_pids), (8, Some(&l.records.last().unwrap().actor.pid), 248), "{system:?}: counted to a bound");
    }
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let (a, b) = (l.start(&sh, "/tmp/x"), l.start(&sh, "/tmp/x"));
    for (by, what) in [(&a, Ssh), (&b, Aws), (&a, Npm)] {
        l.open(by, &[what]);
    }
    assert_eq!(Alert::new(&sweeps(&l.records)[0], State::Shadow, 1).pids, [b.token.key.pid, a.token.key.pid]);
}

/// Two scripts are one program to the log. What started each tells them
/// apart, or the process that did, and one that a timer runs again is still
/// told of once.
#[test]
fn two_scripts_of_one_interpreter_are_told_apart_and_a_job_run_again_is_not() {
    let run = |system, starters: [&str; 2], then: &[What]| {
        let mut l = Log::new(system);
        let init = l.init();
        for (by, what) in starters.into_iter().zip([&[Ssh, Aws, Npm, Codex][..], then]) {
            let by = l.start(&init, by);
            l.run(&by, "/usr/bin/python3", what);
            l.wait(120);
        }
        // Linux's log holds no program starts.
        l.records.retain(|r| system == Platform::MacOs || r.rule.is_some());
        counts(&l.records)
    };
    let (same, fewer) = ([Ssh, Aws, Npm, Codex], [Ssh, Aws, Npm]);
    assert_eq!(run(Platform::MacOs, ["/bin/zsh", "/bin/bash"], &same), [2, 0, 0], "another starter");
    assert_eq!(run(Platform::MacOs, ["/bin/zsh", "/bin/zsh"], &fewer), [1, 0, 1], "the same by name");
    assert_eq!(run(Platform::Linux, ["/bin/sh", "/bin/sh"], &fewer), [2, 0, 0], "another process");
    assert_eq!(run(Platform::Linux, ["/bin/sh", "/bin/sh"], &same), [1, 0, 1], "a timer's job");
}

/// What a program was told of at any time in the while counts, not only the
/// last alert.
#[test]
fn a_kind_told_of_before_the_last_alert_is_not_new() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for what in [[Ssh, Aws, Npm], [Ssh, Aws, Codex], [Ssh, Aws, Npm]] {
        l.run(&sh, "/usr/local/bin/node", &what);
        l.wait(120);
    }
    assert_eq!(counts(&l.records), [2, 0, 1]);
}

/// Another program below the same process has its own alert.
#[test]
fn a_waiting_alert_takes_in_nothing_of_another_program() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let parent = l.start(&sh, "/usr/local/bin/node");
    l.open(&parent, &[Ssh, Aws, Npm]);
    l.run(&parent, "/opt/homebrew/bin/gh", &[GitHub]);
    let told = sweeps(&l.records);
    assert_eq!((told.len(), told[0].phrases(), told[0].programs.len()), (1, vec!["SSH keys", "AWS keys", "npm tokens"], 1));
}

/// A wait that is over takes in nothing of the record that ends it.
#[test]
fn an_open_an_hour_later_is_no_part_of_an_alert_that_waited() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let node = l.start(&sh, "/usr/local/bin/node");
    l.open(&node, &[Ssh, Aws, Npm]);
    l.wait(3_600);
    l.open(&node, &[Browser]);
    assert_eq!(sweeps(&l.records).iter().map(|s| s.phrases().len()).collect::<Vec<_>>(), [3]);
}

/// One record out of its time ends nothing, and a clock set back loses
/// nothing opened after it.
#[test]
fn a_straggler_empties_no_window_and_neither_does_a_clock_set_back() {
    let run = |opens: &[(u64, What)]| {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        let node = l.start(&sh, "/usr/local/bin/node");
        for (at, what) in opens {
            l.ms = at * 1000;
            l.open(&node, &[*what]);
        }
        sweeps(&l.records).len()
    };
    assert_eq!(run(&[(600, Ssh), (601, Aws), (470, Netrc), (602, Npm)]), 1);
    assert_eq!(run(&[(600, Aws), (601, GitHub), (470, Ssh)]), 0, "it does not count with them");
    assert_eq!(run(&[(9_000, Codex), (600, Ssh), (601, Aws), (602, Npm)]), 1);
    // The clock is taken to be back after a few, so that what was before it is let go.
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let node = l.start(&sh, "/usr/local/bin/node");
    l.ms = 9_000_000;
    l.open(&node, &[Codex]);
    l.ms = 600_000;
    for _ in 0..4 {
        l.open(&node, &[Aws]);
        l.wait(1);
    }
    assert_eq!(outcome(&l.records).1.kept()[1], 1);
}

/// The hour's allowance is each account's, and comes back.
#[test]
fn the_hours_allowance_is_one_accounts_and_ends_with_the_hour() {
    let flood = |uids: &[u32], gap: u64| {
        let mut l = Log::new(Platform::MacOs);
        let mut sh = l.terminal();
        for uid in uids {
            sh.token.users.euid = *uid;
            for i in 0..PER_HOUR + 1 {
                l.run(&sh, &format!("/Users/dev/bin/x{i}"), &[Ssh, Aws, Npm]);
            }
            l.wait(gap);
        }
        counts(&l.records)
    };
    let six = PER_HOUR as u64;
    assert_eq!(flood(&[501, 501], 60), [six, 2, six], "the seventh, twice, and the six again");
    assert_eq!(flood(&[501, 502], 60), [2 * six, 2, 0], "another account has its own");
    assert_eq!(flood(&[501, 502, 503, 504, 505], 60), [PER_HOUR_ALL as u64, 5 * (six + 1) - PER_HOUR_ALL as u64, 0], "all together no more than so many");
    // Another hour, and a new kind for each.
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for what in [Npm, Codex] {
        for i in 0..PER_HOUR {
            l.run(&sh, &format!("/Users/dev/bin/x{i}"), &[Ssh, Aws, what]);
        }
        l.wait(3_700);
    }
    assert_eq!(counts(&l.records), [2 * six, 0, 0]);
}

/// A sweep with no room to wait, or past the hour's allowance, is counted
/// once however many more files it opens, and noted once a minute.
#[test]
fn a_sweep_that_is_not_told_of_is_counted_once_and_noted() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for i in 0..WAITING + 3 {
        let p = l.start(&sh, &format!("/Users/dev/bin/x{i}"));
        l.open(&p, &[Ssh, Aws, Npm, Codex, Kube, GitHub]);
    }
    assert!(l.ms < 9_000, "within one wait");
    let mut o = Outside::default();
    let mut notes: Vec<Dropped> = Vec::new();
    for r in &l.records {
        o.feed(r);
        notes.extend(o.note(false));
    }
    assert_eq!((o.capped, o.kept()[2], notes.len()), (3, WAITING, 1));
    o.settle(None);
    notes.extend(o.note(true));
    let past = (3 + WAITING - PER_HOUR) as u64;
    assert_eq!((o.capped, notes.iter().map(|n| n.dropped).sum::<u64>(), notes.len()), (past, past, 2));
    assert_eq!((notes[0].used, notes[1].used, notes[0].schema, notes[0].kind, notes[0].detector), ("room", "hour", 3, "alert_dropped", "credential_sweep"));
    assert!(o.note(true).is_none());
    let v = serde_json::to_value(crate::finding::Entry::OutsideDropped(notes.remove(0))).unwrap();
    assert_eq!((v["dropped"].as_u64(), v.get("session")), (Some(1), None));
}

/// The same program's next open of a kind takes the last one's place, and the
/// programs told of are the newest 64.
#[test]
fn what_is_kept_of_one_program_and_of_those_told_of_does_not_grow() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let node = l.start(&sh, "/usr/local/bin/node");
    l.open(&node, &[Aws; 50]);
    l.open(&node, &[Npm; 50]);
    assert_eq!(outcome(&l.records).1.kept()[1], 2);
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for i in 0..80 {
        l.run(&sh, &format!("/Users/dev/bin/x{i}"), &[Ssh, Aws, Npm]);
        l.wait(601);
    }
    let (told, o) = outcome(&l.records);
    assert_eq!((told.len(), o.kept()[3]), (80, 64));
}

/// Both ends of a long path are kept, and two that differ in the middle alone
/// are two programs.
#[test]
fn a_deep_path_keeps_its_file_name_and_is_told_from_another() {
    let deep = |n: u32| format!("/Users/dev/{}/{n}/{}/stealer", "a".repeat(200), "b".repeat(200));
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for n in 0..2 {
        l.run(&sh, &deep(n), &[Ssh, Aws, Npm]);
    }
    let told = sweeps(&l.records);
    assert_eq!(told.len(), 2);
    let path = &told[0].programs[0];
    assert!(path.starts_with("/Users/dev/") && path.contains('…') && path.ends_with("/stealer") && path.len() <= crate::summary::PATH_BYTES, "{path}");
    assert_eq!(crate::summary::cut_middle("/a/b"), "/a/b");
    let long = crate::summary::cut_middle(&format!("{}\u{202e}é", "é\n".repeat(400)));
    assert!(long.ends_with("\\u{202e}é") && long.len() <= crate::summary::PATH_BYTES, "{long}");
}

/// An alert names four programs and says how many more there were.
#[test]
fn an_alert_says_how_many_programs_it_does_not_name() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for (tool, what) in [("cat", Ssh), ("cp", Aws), ("dd", Npm), ("head", Kube), ("tail", GitHub), ("nl", Codex)] {
        l.run(&sh, &format!("/usr/bin/{tool}"), &[what]);
    }
    let a = Alert::new(&sweeps(&l.records)[0], State::Shadow, 1);
    assert_eq!((a.programs.len(), a.more_programs, a.pids.len()), (4, 2, 6));
    assert_eq!(serde_json::to_value(alert(pasted_copies, Platform::MacOs)).unwrap().get("more_programs"), None);
}

fn alert(piece: fn(&mut Log), system: Platform) -> Alert {
    let (_, records) = logs(piece, system).swap_remove(0);
    Alert::new(&sweeps(&records)[0], State::Shadow, 7)
}

/// The words are fixed; what a program chose is in fields of its own, cut and
/// shown; and the log's reader takes the line for no other kind.
#[test]
fn the_alert_says_what_was_opened_by_what_and_what_to_do() {
    let a = alert(pasted_copies, Platform::MacOs);
    assert_eq!(a.opened, ["SSH keys", "browser logins", "a wallet or password store", "AWS keys"]);
    assert_eq!((a.programs.join(" "), a.started_by.as_deref(), a.uid), ("/bin/cat /bin/cp".into(), Some("/bin/bash"), Some(501)));
    assert!(a.reason.starts_with("In about a minute, outside every agent session, programs started together opened SSH keys, browser logins, a wallet or password store and AWS keys."), "{}", a.reason);
    assert_eq!(a.techniques.iter().map(|t| t.id).collect::<Vec<_>>(), ["T1552.004", "T1555.003", "T1555", "T1552.001"]);
    assert_eq!((a.count, a.threshold, a.evidence.len()), (4, KINDS_PRIVATE, 4));
    let l = alert(python_import, Platform::Linux);
    assert_eq!((l.programs.join(" "), l.started_by, l.uid), ("/usr/bin/python3.14".into(), None, None));
    assert!(l.reason.contains("one program opened SSH keys"));
    let all = alert(ruby_build, Platform::MacOs);
    assert_eq!(all.opened.len(), KINDS.len());
    assert!(all.reason.len() <= crate::alert::REASON_BYTES, "{}", all.reason.len());
    for words in [&all.reason, all.did, all.did_not, all.advice, all.rate] {
        assert!(!words.contains(['\'', '\u{2019}', '\u{2013}', '\u{2014}']), "{words}");
    }
    let v: serde_json::Value = serde_json::to_value(crate::finding::Entry::Outside(all)).unwrap();
    assert_eq!((v["schema"].as_u64(), v["kind"].as_str(), v["detector"].as_str(), v["state"].as_str(), v.get("session")), (Some(4), Some("outside_alert"), Some("credential_sweep"), Some("shadow"), None));
}

/// The line `guard log` is tested on is one the analyser writes.
#[test]
fn an_alert_has_the_shape_guard_log_reads() {
    let line = serde_json::to_string(&alert(|l| {
        let sh = l.terminal();
        l.run(&sh, "/opt/homebrew/bin/python3", &[Ssh, Aws, Kube, Npm]);
    }, Platform::MacOs)).unwrap();
    assert_eq!(line, include_str!("../outside.example.json").trim_end(), "regenerate outside.example.json from this line if the format is meant to change");
}

#[test]
fn a_programs_own_path_is_cut_and_shown_in_the_alert() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    l.run(&sh, &format!("/Users/dev/\u{202e}\n{}", "p".repeat(900)), &[Ssh, Aws, Npm]);
    let a = Alert::new(&sweeps(&l.records)[0], State::Shadow, 1);
    assert!(a.programs[0].len() <= crate::summary::PATH_BYTES && !a.programs[0].contains(['\n', '\u{202e}']), "{:?}", a.programs);
}

// Start-up entries: on a Mac a launchd job, on Linux a systemd unit, an
// autostart entry or a crontab, whatever puts it in place.

const PLUGIN: &str = "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)";
const BREW_RUBY: &str = "/opt/homebrew/Library/Homebrew/vendor/portable-ruby/4.0.6/bin/ruby";
const AGENTS: &str = "/Users/dev/Library/LaunchAgents";

impl Log {
    fn job(&mut self, by: &Proc, event: EventKind, at: &str) {
        assert!(policy::persist::planted_on(self.system, at).is_some(), "{at}");
        let target = match event {
            EventKind::AuthRename if self.mac() => Target::Move { source: format!("{at}.tmp"), destination: at.into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false },
            _ => Target::File { path: at.into(), alias_of: None },
        };
        let mut r = rec(None, 0, event, target);
        (r.rule, r.wrote) = (Some(policy::persist::RULE.into()), event == EventKind::AuthOpen);
        self.push(by, r);
    }

    /// `parent` runs `path`, which makes the job `name` in the home.
    fn plant(&mut self, parent: &Proc, path: &str, name: &str) {
        let p = self.start(parent, path);
        self.job(&p, EventKind::AuthCreate, &format!("{AGENTS}/{name}.plist"));
    }
}

fn found(piece: impl Fn(&mut Log)) -> [usize; 2] {
    let mut l = Log::new(Platform::MacOs);
    piece(&mut l);
    let written: Vec<Record> = l.records.iter().filter(|r| r.rule.is_some()).cloned().collect();
    [sweeps(&l.records).len(), sweeps(&written).len()]
}

#[test]
fn a_script_that_sets_a_program_to_start_by_itself_is_told_of_once() {
    let pieces: [Piece; 9] = [
        ("an editor's extension", |l| {
            let init = l.init();
            let app = l.start(&init, "/Applications/Visual Studio Code.app/Contents/MacOS/Electron");
            l.plant(&app, PLUGIN, "com.x");
        }),
        ("the same, nobody having signed the editor", |l| {
            let init = l.init();
            l.plant(&init, "/Users/dev/apps/VSCodium.app/Contents/Frameworks/VSCodium Helper (Plugin).app/Contents/MacOS/VSCodium Helper (Plugin)", "com.x");
        }),
        ("a pasted AppleScript", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/usr/bin/osascript", "com.x");
        }),
        ("a pasted script", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/bin/bash", "com.x");
        }),
        ("a pasted script's copy", |l| {
            let sh = l.terminal();
            let bash = l.start(&sh, "/bin/bash");
            l.plant(&bash, "/bin/cp", "com.x");
        }),
        ("a gem's native build", |l| {
            let sh = l.terminal();
            let gem = l.start(&sh, "/opt/homebrew/opt/ruby/bin/ruby");
            l.plant(&gem, "/opt/homebrew/opt/ruby/bin/ruby", "com.x");
        }),
        ("a Python import, made beside and moved into place", |l| {
            let sh = l.terminal();
            let python = l.start(&sh, "/opt/homebrew/bin/python3.14");
            l.job(&python, EventKind::AuthCreate, &format!("{AGENTS}/com.x.plist"));
            l.job(&python, EventKind::AuthOpen, &format!("{AGENTS}/com.x.plist"));
            l.job(&python, EventKind::AuthRename, &format!("{AGENTS}/com.x.plist"));
        }),
        ("a fetched program nobody signed", |l| {
            let sh = l.terminal();
            let bash = l.start(&sh, "/bin/bash");
            l.plant(&bash, "/private/tmp/.x86", "com.x");
        }),
        ("a script as root through sudo", |l| {
            let mut sh = l.terminal();
            sh.token.users.euid = 0;
            let python = l.start(&sh, "/usr/bin/python3");
            l.job(&python, EventKind::AuthCreate, "/Library/LaunchDaemons/com.x.plist");
        }),
    ];
    for (name, piece) in pieces {
        assert_eq!(found(piece), [1, 1], "{name}, at all and at decisions");
    }
    for at in ["/private/var/folders/ab/cd/T/x", "/private/var/tmp/x", "/Users/dev/Downloads/x", "/Users/dev/Library/Caches/x/y", "/Users/dev/.npm/_npx/1/x", "/Users/dev/.cache/x"] {
        assert_eq!(found(|l| {
            let sh = l.terminal();
            l.plant(&sh, at, "com.x");
        }), [1, 1], "{at}");
    }
}

#[test]
fn ordinary_programs_that_add_a_job_are_not_told_of() {
    let pieces: [Piece; 14] = [
        ("brew services", |l| {
            let sh = l.terminal();
            let bash = l.start(&sh, "/bin/bash");
            l.plant(&bash, BREW_RUBY, "homebrew.mxcl.postgresql@18");
        }),
        ("brew services on Intel", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/usr/local/Homebrew/Library/Homebrew/vendor/portable-ruby/4.0.6/bin/ruby", "homebrew.mxcl.redis");
        }),
        ("an installer package's own script", |l| {
            let mut init = l.init();
            (init.token.users.euid, init.token.users.auid) = (0, u32::MAX);
            for path in ["/bin/bash", "/bin/cp", "/usr/bin/python3", "/private/tmp/PKInstallSandbox.x/Scripts/helper"] {
                let p = l.start(&init, path);
                l.job(&p, EventKind::AuthCreate, "/Library/LaunchDaemons/com.vendor.helper.plist");
            }
        }),
        ("an application that adds its own", |l| {
            let init = l.init();
            l.plant(&init, "/Applications/Docker.app/Contents/MacOS/com.docker.backend", "com.docker.helper");
        }),
        ("a signed updater from a temporary folder", |l| {
            let init = l.init();
            let mut p = l.start(&init, "/private/var/folders/ab/cd/T/GoogleUpdater.app/Contents/MacOS/GoogleUpdater");
            p.team = true;
            l.job(&p, EventKind::AuthCreate, &format!("{AGENTS}/com.google.GoogleUpdater.wake.plist"));
        }),
        ("a tool from Homebrew that nobody signed", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/opt/homebrew/bin/yabai", "com.koekeishiya.yabai");
        }),
        ("one a language's package manager installed", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/Users/dev/.cargo/bin/x", "com.x");
        }),
        ("vim", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/usr/bin/vim", "local.backup");
        }),
        ("an editor's window", |l| {
            let init = l.init();
            l.plant(&init, "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "local.backup");
        }),
        ("a dotfile manager", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/opt/homebrew/bin/chezmoi", "local.backup");
        }),
        ("git, of a repository of dotfiles", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/opt/homebrew/bin/git", "local.backup");
        }),
        ("plutil", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/usr/bin/plutil", "local.backup");
        }),
        ("Migration Assistant", |l| {
            let init = l.init();
            l.plant(&init, "/System/Library/PrivateFrameworks/SystemMigration.framework/Resources/systemmigrationd", "local.backup");
        }),
        ("defaults, refused to everyone", |l| {
            let sh = l.terminal();
            l.plant(&sh, "/usr/bin/python3", "local.backup");
            let r = l.records.last_mut().unwrap();
            (r.would, r.sent) = (Verdict::Deny, Answer::Deny);
        }),
    ];
    for (name, piece) in pieces {
        assert_eq!(found(piece), [0, 0], "{name}, at all and at decisions");
    }
}

/// What a person types, and the tools that are scripts themselves, are told
/// of: nothing in the log tells them from a pasted command.
#[test]
fn ordinary_scripts_that_add_a_job_are_told_of_and_once_for_each_file() {
    for path in ["/bin/cp", "/bin/zsh", "/usr/local/bin/node", "/usr/bin/perl", "/usr/bin/rsync", "/opt/homebrew/bin/python3"] {
        let daily = |l: &mut Log| {
            for _ in 0..20 {
                let sh = l.terminal();
                l.plant(&sh, path, "local.mine");
                l.wait(3_600);
            }
        };
        assert_eq!(found(daily), [1, 1], "{path}, the same file at every build");
    }
    let two = |gap: u64| {
        found(|l: &mut Log| {
            let sh = l.terminal();
            for name in ["a", "b", "a", "b"] {
                l.plant(&sh, "/bin/cp", name);
                l.wait(gap);
            }
        })
    };
    assert_eq!((two(1), two(3_600)), ([1, 1], [2, 2]), "a script's two files together, and apart");
    // Every file of a note is remembered, not the first alone.
    assert_eq!(found(|l| {
        let sh = l.terminal();
        for _ in 0..3 {
            for name in ["a", "b", "c"] {
                l.plant(&sh, "/bin/cp", name);
            }
            l.wait(3_600);
        }
    }), [1, 1], "three files together, again and again");
    // Another program at the same place is told of.
    assert_eq!(found(|l| {
        let sh = l.terminal();
        l.plant(&sh, "/bin/cp", "a");
        l.wait(60);
        l.plant(&sh, "/usr/bin/python3", "a");
    }), [2, 2]);
}

const UNITS: &str = "/home/dev/.config/systemd/user";

/// The notes on what `path` puts at `at` on Linux, run from a terminal.
fn on_linux(path: &str, event: EventKind, at: &str) -> Vec<Alert> {
    let mut l = Log::new(Platform::Linux);
    let sh = l.terminal();
    let p = l.start(&sh, path);
    l.job(&p, event, at);
    sweeps(&l.records).iter().map(|s| Alert::new(s, State::Shadow, 1)).collect()
}

#[test]
fn a_start_up_entry_on_linux_is_told_of_by_what_put_it_there() {
    let unit = format!("{UNITS}/x.service");
    let places = [
        (unit.as_str(), "T1543"),
        ("/etc/systemd/system/x.service", "T1543"),
        ("/home/dev/.config/autostart/x.desktop", "T1547.013"),
        ("/var/spool/cron/crontabs/dev", "T1053.003"),
    ];
    for path in ["/usr/bin/python3.12", "/usr/bin/node", "/usr/bin/bash", "/usr/bin/cp", "/usr/bin/curl", "/usr/bin/tee", "/home/dev/.vscode-server/bin/x/node", "/tmp/.x86", "/var/tmp/x", "/dev/shm/x", "/home/dev/Downloads/x", "/home/dev/.cache/x/y", "/home/dev/.npm/_npx/1/x", "/root/.cache/x"] {
        for (at, technique) in places {
            for event in [EventKind::AuthCreate, EventKind::AuthLink, EventKind::AuthRename] {
                let got = on_linux(path, event, at);
                assert_eq!(got.len(), 1, "{path} {at} {event:?}");
                let a = &got[0];
                assert_eq!((a.detector, a.programs.as_slice(), a.evidence[0].what.as_str(), a.techniques[0].id), (STARTUP, &[path.to_owned()][..], at, technique));
                assert_eq!((a.uid, a.started_by.as_deref(), a.techniques.len()), (None, None, 1), "a Linux log names neither");
            }
        }
    }
}

#[test]
fn ordinary_programs_that_add_a_start_up_entry_on_linux_are_not_told_of() {
    for (path, event, at) in [
        ("/usr/bin/dpkg", EventKind::AuthRename, "/etc/systemd/system/x.service"),
        ("/usr/bin/apt-get", EventKind::AuthCreate, "/etc/xdg/autostart/x.desktop"),
        ("/usr/lib/systemd/systemd", EventKind::AuthLink, "/home/dev/.config/systemd/user/default.target.wants/x.service"),
        ("/usr/bin/systemctl", EventKind::AuthLink, "/etc/systemd/system/multi-user.target.wants/x.service"),
        ("/usr/lib/snapd/snapd", EventKind::AuthRename, "/etc/systemd/system/snap.x.service"),
        ("/usr/bin/crontab", EventKind::AuthRename, "/var/spool/cron/crontabs/dev"),
        ("/usr/bin/gnome-session-properties", EventKind::AuthCreate, "/home/dev/.config/autostart/x.desktop"),
        ("/usr/libexec/xdg-desktop-portal", EventKind::AuthCreate, "/home/dev/.config/autostart/x.desktop"),
        ("/opt/Signal/signal-desktop", EventKind::AuthCreate, "/home/dev/.config/autostart/x.desktop"),
        ("/tmp/.mount_ObsidiAbC123/obsidian", EventKind::AuthCreate, "/home/dev/.config/autostart/x.desktop"),
        ("/usr/share/code/code", EventKind::AuthCreate, "/home/dev/.config/systemd/user/x.service"),
        ("/usr/bin/vim.basic", EventKind::AuthCreate, "/home/dev/.config/systemd/user/x.service"),
        ("/home/dev/.local/bin/chezmoi", EventKind::AuthRename, "/home/dev/.config/systemd/user/x.service"),
    ] {
        assert_eq!(on_linux(path, event, at).len(), 0, "{path}");
    }
    let mut l = Log::new(Platform::Linux);
    let sh = l.terminal();
    let python = l.start(&sh, "/usr/bin/python3.12");
    l.job(&python, EventKind::AuthCreate, &format!("{UNITS}/x.service"));
    let outside = l.records[0].clone();
    l.records[0].agent = Some(tag(AgentKind::ClaudeCode, "1.1"));
    assert_eq!(sweeps(&l.records).len(), 0, "in a session");
    // The same file, put there at each build, is one note.
    let daily: Vec<Record> = (0..5).map(|i| Record { seq: i, ts: format!("2026-11-21T0{i}:00:00.000000Z"), ..outside.clone() }).collect();
    assert_eq!(sweeps(&daily).len(), 1);
}

/// Neither kind of note takes in the other's records, in either order.
#[test]
fn a_start_up_entry_and_a_sweep_by_one_program_are_two_notes() {
    for first in [true, false] {
        let mut l = Log::new(Platform::MacOs);
        let sh = l.terminal();
        let python = l.start(&sh, "/usr/bin/python3");
        let job = format!("{AGENTS}/com.x.plist");
        if first {
            l.job(&python, EventKind::AuthCreate, &job);
        }
        l.open(&python, &[Ssh, Aws, Npm]);
        if !first {
            l.job(&python, EventKind::AuthCreate, &job);
        }
        let mut got: Vec<(&str, u32, usize)> = sweeps(&l.records).iter().map(|s| Alert::new(s, State::Shadow, 1)).map(|a| (a.detector, a.count, a.evidence.len())).collect();
        got.sort_unstable();
        assert_eq!(got, [(DETECTOR, 3, 3), (STARTUP, 1, 1)], "{first}");
    }
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    l.plant(&sh, "/usr/bin/python3", "com.x");
    l.records.iter_mut().for_each(|r| r.agent = Some(tag(AgentKind::ClaudeCode, "1.1")));
    assert_eq!(sweeps(&l.records).len(), 0, "in a session");
}

/// Each detector has an hour's allowance of its own, so that jobs keep no
/// sweep from being told of, and a note of what is past it names the detector.
#[test]
fn start_up_entries_have_an_allowance_of_their_own() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    for i in 0..PER_HOUR + 2 {
        l.plant(&sh, "/bin/cp", &format!("job{i}"));
        l.wait(60);
    }
    let python = l.start(&sh, "/usr/bin/python3");
    l.open(&python, &[Ssh, Aws, Npm]);
    let mut o = Outside::default();
    let mut told: Vec<Sweep> = l.records.iter().flat_map(|r| o.feed(r)).collect();
    told.extend(o.settle(None));
    let of = |detector: &str| told.iter().filter(|s| s.detector() == detector).count();
    assert_eq!((of(STARTUP), of(DETECTOR), o.alerts, o.capped), (PER_HOUR, 1, PER_HOUR as u64 + 1, 2));
    let sweep = Alert::new(told.last().unwrap(), State::Shadow, 1);
    assert_eq!((sweep.detector, sweep.count, sweep.evidence.len()), (DETECTOR, 3, 3), "told in full");
    assert_eq!(o.note(true).map(|d| (d.detector, d.used, d.dropped)), Some((STARTUP, "hour", 2)));
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let bash = l.start(&sh, "/bin/bash");
    for i in 0..FILES_NAMED + 4 {
        l.job(&bash, EventKind::AuthCreate, &format!("{AGENTS}/job{i}.plist"));
    }
    let a = Alert::new(&sweeps(&l.records)[0], State::Shadow, 1);
    assert_eq!((a.evidence.len(), a.pids.len()), (FILES_NAMED, 1));
}

/// The words are fixed, and `guard log` is tested on this line.
#[test]
fn the_alert_of_a_start_up_entry_names_the_file_and_what_put_it_there() {
    let mut l = Log::new(Platform::MacOs);
    let sh = l.terminal();
    let bash = l.start(&sh, "/bin/bash");
    l.plant(&bash, "/usr/bin/osascript", "com.x");
    let a = Alert::new(&sweeps(&l.records)[0], State::Shadow, 7);
    for words in [&a.reason, a.did, a.did_not, a.advice, a.rate] {
        assert!(!words.contains(['\'', '\u{2019}', '\u{2013}', '\u{2014}']), "{words}");
        assert!(words.len() <= crate::alert::REASON_BYTES, "{}", words.len());
    }
    let line = serde_json::to_string(&a).unwrap();
    assert_eq!(line, include_str!("../startup.example.json").trim_end(), "regenerate startup.example.json from this line if the format is meant to change");
}

/// The techniques are rows of the coverage map, under the names it gives.
#[test]
fn each_technique_is_named_as_the_coverage_map_names_it() {
    let map = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/attack-coverage.tsv")).unwrap();
    for t in KINDS.iter().map(|k| k.technique).chain([STARTS, AUTOSTART, CRON]) {
        assert!(map.lines().any(|l| l.starts_with(&format!("{}\t{}\t", t.id, t.name))), "{}", t.id);
    }
}

/// What a program looks like is read from its name, whatever its version.
#[test]
fn a_programs_class_is_read_from_its_name() {
    for p in ["/usr/bin/python3", "/x/python3.14", "/x/Python", "/x/node", "/x/ruby3.3", "/x/perl5.34", "(unknown)", "/x/pypy3.11"] {
        assert_eq!(class(p), Class::Interpreter, "{p}");
    }
    for p in ["/bin/cat", "/bin/zsh", "/usr/bin/osascript", "/x/rg", "/x/7z", "/usr/bin/sort", "/usr/bin/cut", "/x/sqlite3", "/usr/bin/hexdump", "/usr/bin/nl", "/bin/pax", "/usr/bin/cpio", "/x/jq", "/usr/bin/split", "/usr/bin/diff", "/x/gtar", "/x/pwsh"] {
        assert_eq!(class(p), Class::FileTool, "{p}");
    }
    for p in ["/x/pythonic", "/x/catalogue", "/x/restic", "/x/aws", "/x/"] {
        assert_eq!(class(p), Class::Own, "{p}");
    }
}

/// What a record costs here, by its kind, with as much kept as ever is.
#[test]
#[ignore = "prints a table"]
fn print_the_cost_of_a_record() {
    let mut l = Log::new(Platform::MacOs);
    let init = l.init();
    for i in 0..5_000 {
        let sh = l.start(&init, &format!("/Users/dev/bin/{i}"));
        l.open(&sh, &[EVERY[i % EVERY.len()]]);
        l.ms -= 60;
    }
    let mut o = Outside::default();
    l.records.iter().for_each(|r| drop(o.feed(r)));
    let opens: Vec<Record> = l.records.iter().filter(|r| r.rule.is_some()).cloned().collect();
    let starts: Vec<Record> = l.records.iter().filter(|r| r.rule.is_none()).cloned().collect();
    let inside: Vec<Record> = starts.iter().map(|r| Record { agent: Some(tag(AgentKind::ClaudeCode, "1.1")), ..r.clone() }).collect();
    for (what, records) in [("an open of a credential", opens), ("a program or a child started", starts), ("a record of a session", inside)] {
        let began = std::time::Instant::now();
        for _ in 0..20 {
            records.iter().for_each(|r| drop(o.feed(r)));
        }
        println!("{what}: {:.3} us", began.elapsed().as_secs_f64() * 1e6 / (20 * records.len()) as f64);
    }
    println!("kept {:?}", o.kept());
}
