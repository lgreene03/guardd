//! A block of every rule, of every event a daemon names it by and of every
//! detail its words read, for the tests that hold all of Guard's words to one
//! thing. What the policy crate protects is listed here by name, and
//! `every_protected_thing_has_a_sample` fails for one added there and not here.

use control::protocol::{Block, Outcome};
use model::{AgentKind, Outer, OriginClass};
use policy::Protected;

pub const KINDS: [AgentKind; 17] = [
    AgentKind::ClaudeCode,
    AgentKind::Codex,
    AgentKind::InstallScript,
    AgentKind::SelfTest,
    AgentKind::BuildScript,
    AgentKind::GeminiCli,
    AgentKind::CopilotCli,
    AgentKind::OpenCode,
    AgentKind::CursorAgent,
    AgentKind::Aider,
    AgentKind::KiroCli,
    AgentKind::Cline,
    AgentKind::OpenClaw,
    AgentKind::CiStep,
    AgentKind::Remote,
    AgentKind::Content,
    AgentKind::Exposed,
];

/// One of each class, for the walks over every rule and event.
pub const FEW_KINDS: [AgentKind; 6] =
    [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed];

/// What a file rule's block is about, by the events `event_name` gives in the
/// macOS feed and `block_shaped` in Linux's.
const ON_A_FILE: [&str; 15] = [
    "open", "write", "create", "delete", "truncate", "rename", "exchangedata", "link", "clone", "copy", "change", "defaults", "defaults read", "mount", "remount",
];

/// The machine's settings' programs, and the files they keep.
const SETTINGS: [&str; 41] = [
    "socketfilterfw", "pfctl", "spctl", "csrutil", "nvram", "diskutil", "dd", "asr", "newfs", "log", "fdisk", "gpt", "pdisk", "fdesetup", "networksetup", "profiles",
    "systemsetup", "bputil", "firmwarepasswd", "bless", "kmutil", "kextload", "kextunload", "kextutil", "systemextensionsctl", "softwareupdate", "tccutil", "sfltool",
    "DevToolsSecurity", "automationmodetool", "audit", "scutil", "scselect", "ipconfig", "route", "sharing", "security", "defaults", "unmark", "write", "delete",
];

/// One thing a rule protects, with the files, events and details of its blocks.
pub struct Set {
    pub protected: Protected,
    pub files: Vec<&'static str>,
    pub events: Vec<&'static str>,
    pub details: Vec<Option<String>>,
}

fn set(protected: Protected, files: &[&'static str], events: &[&'static str]) -> Set {
    Set { protected, files: files.to_vec(), events: events.to_vec(), details: vec![None] }
}

fn with(mut s: Set, details: impl IntoIterator<Item = String>) -> Set {
    s.details = details.into_iter().map(Some).collect();
    s
}

/// Every set, by the names the policy crate gives what it protects.
pub fn sets() -> Vec<Set> {
    use policy::*;
    let mut out: Vec<Set> = [
        (AWS, "/Users/e2/.aws/credentials"),
        (SSH, "/Users/e2/.ssh/id_ed25519"),
        (NPMRC, "/Users/e2/.npmrc"),
        (GH_HOSTS, "/Users/e2/.config/gh/hosts.yml"),
        (GIT_CREDENTIALS, "/Users/e2/.git-credentials"),
        (BROWSER, "/Users/e2/Library/Application Support/Google/Chrome/Default/Cookies"),
        (apps::APP_LOGIN, "/Users/e2/Library/Application Support/Slack/Cookies"),
        (FOLDER, "/Users/e2/.aws"),
        (NETRC, "/Users/e2/.netrc"),
        (REGISTRY, "/Users/e2/.cargo/credentials.toml"),
        (KUBE, "/Users/e2/.kube/config"),
        (DOCKER, "/Users/e2/.docker/config.json"),
        (TERRAFORM, "/Users/e2/.terraform.d/credentials.tfrc.json"),
        (GCLOUD, "/Users/e2/.config/gcloud/credentials.db"),
        (AZURE, "/Users/e2/.azure/msal_token_cache.json"),
        (TOOL_LOGIN, "/Users/e2/.config/doctl/config.yaml"),
        (BROKER_HAND_BACK, "/Users/e2/.guard-hand-back"),
        (CLOSED, "/home/e2/closed/x"),
        (CI_LOCATED, "/home/runner/creds.json"),
        (WALLET, "/Users/e2/Library/Application Support/Bitcoin/wallets/w.dat"),
        (EXTENSION_STORE, "/Users/e2/Library/Application Support/Google/Chrome/Default/Local Extension Settings/x"),
        (PASSWORD_STORE, "/Users/e2/.password-store/a.gpg"),
        (KEYCHAIN_DB, "/Users/e2/Library/Keychains/U/keychain-2.db"),
        (LOGIN_KEYCHAIN, "/Users/e2/Library/Keychains/login.keychain-db"),
        (DESKTOP_KEYRING, "/home/e2/.local/share/keyrings/login.keyring"),
        (logins::NSS_KEYS, "/home/e2/.pki/nssdb/key4.db"),
        (CODEX_LOGIN, "/Users/e2/.codex/auth.json"),
        (CLAUDE_LOGIN, "/Users/e2/.claude/.credentials.json"),
        (GEMINI_LOGIN, "/Users/e2/.gemini/oauth_creds.json"),
        (COPILOT_LOGIN, "/Users/e2/.config/github-copilot/hosts.json"),
        (COPILOT_CLI_LOGIN, "/Users/e2/.copilot/config.json"),
        (OPENCODE_LOGIN, "/Users/e2/.local/share/opencode/auth.json"),
        (AIDER_LOGIN, "/Users/e2/.aider.conf.yml"),
        (KIRO_LOGIN, "/Users/e2/.kiro/secrets.json"),
        (CLINE_LOGIN, "/Users/e2/.cline/data/secrets.json"),
        (OPENCLAW_LOGIN, "/Users/e2/.openclaw/secrets.json"),
        (reads::SCRIPT_READS, "/Users/e2/w/x"),
        (reads::ENV, "/Users/e2/w/.env"),
        (SCRIPT_TOOL_LOGIN, "/Users/e2/.fly/config.yml"),
        (PRIVATE_KEY, "/Users/e2/.config/sops/age/keys.txt"),
        (reads::HISTORY, "/Users/e2/.zsh_history"),
        (reads::AGENT_CONFIG, "/Users/e2/.claude.json"),
        (reads::PROJECT_NPMRC, "/Users/e2/w/.npmrc"),
        (reads::COMMAND_HISTORY, "/Users/e2/.python_history"),
        (reads::SAVED_LOGIN, "/Users/e2/.vault-token"),
        (records::MAIL, "/Users/e2/Library/Mail/V10/x"),
        (records::MESSAGES, "/Users/e2/Library/Messages/chat.db"),
        (system::SYSTEM_KEYS, "/etc/ssh/ssh_host_ed25519_key"),
        (system::SYSTEM_ACCOUNTS, "/etc/shadow"),
        (system::ACCOUNT_RECORD, "/var/db/dslocal/nodes/Default/users/e2.plist"),
        (system::TICKET_CACHE, "/tmp/krb5cc_1000"),
        (system::MAIL_SPOOL, "/var/mail/e2"),
    ]
    .into_iter()
    .map(|(p, file)| set(p, &[file], &ON_A_FILE))
    .collect();
    out.push(set(AGENT_SOCKET, &["/private/tmp/com.apple.launchd.x/Listeners"], &["connect", "bind", "delete", "rename", "link", "create", "copy", "change"]));
    out.push(with(set(AGENT_SOCKET, &["/Users/e2/.ssh/agent.sock"], &["connect"]), control::agent::Refusal::ALL.into_iter().map(|r| r.name().to_owned())));
    out.push(with(set(AGENT_SOCKET, &["/usr/bin/ssh-agent"], &["signal"]), ["signal TERM".to_owned()]));
    out.push(set(mount::SNAPSHOT, &["/Volumes/snap"], &["mount", "remount", "tmutil"]));
    out.push(with(set(broker::BROKER, &["/var/run/guard/broker.sock"], &["connect"]), broker::Refusal::ALL.into_iter().map(|r| r.name().to_owned())));
    out.push(set(START_AGENT, &["/Users/e2/.local/bin/claude"], &["exec"]));
    let guard = ["signal KILL", "signal TERM", "suspend", "take its task port", "write", "read", "delete", "create", "truncate", "change its mode", "copy over", "rename to /tmp/x", "launchctl bootout system/x"];
    out.push(with(set(tamper::GUARD_SELF, &["/Library/Application Support/Guard/guards.json"], &["signal", "suspend", "task", "open", "delete", "create", "truncate", "change", "copy", "rename", "launchctl", "shutdown"]), guard.map(str::to_owned)));
    out.push(set(
        persist::PLANTING,
        &[
            "/Users/e2/.zshrc", "/Users/e2/Library/LaunchAgents/x.plist", "/Users/e2/w/.vscode/settings.json", "/Users/e2/.claude/skills/x/SKILL.md", "/usr/local/bin/x",
            "/Users/e2/w/node_modules/x/index.js", "/Users/e2/.ssh/authorized_keys",
        ],
        &["write", "create", "delete", "truncate", "rename", "exchangedata", "link", "clone", "copy", "change", "defaults", "mount", "remount"],
    ));
    out.push(set(
        bundles::APPLICATION,
        &["/Applications/Chat.app/Contents/Resources/app.asar"],
        &["write", "create", "delete", "truncate", "rename", "exchangedata", "link", "clone", "copy"],
    ));
    for (kind, file) in [
        (packaged::Kind::Accounts, "/etc/passwd"),
        (packaged::Kind::LoginModule, "/usr/lib/security/pam_unix.so"),
        (packaged::Kind::Trusted, "/etc/ssl/certs/ca-certificates.crt"),
        (packaged::Kind::Unit, "/usr/lib/systemd/system/x.service"),
        (packaged::Kind::DeviceRule, "/usr/lib/udev/rules.d/99-x.rules"),
        (packaged::Kind::Program, "/usr/bin/ssh"),
        (packaged::Kind::AdminProgram, "/usr/sbin/sshd"),
        (packaged::Kind::Library, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
        (packaged::Kind::Application, "/opt/google/chrome/chrome"),
        (packaged::Kind::DesktopEntry, "/usr/share/applications/x.desktop"),
        (packaged::Kind::LoginScreen, "/etc/login.defs"),
        (packaged::Kind::Service, "/etc/default/ssh"),
        (packaged::Kind::BrowserProfile, "/home/dev/.config/google-chrome/Default/Preferences"),
        (packaged::Kind::Mail, "/home/dev/Mail/inbox"),
        (packaged::Kind::Packages, "/usr/bin/ssh"),
    ] {
        out.push(set(kind.protected(), &[file], &["open", "create", "delete", "rename"]));
    }
    for (kind, file) in [(packaged::Kind::Watcher, "/etc/audit/rules.d/audit.rules"), (packaged::Kind::Backup, "/var/backups/x")] {
        out.push(set(kind.protected(), &[file], &["delete", "rename"]));
    }
    out.push(set(bulk::BULK, &["/Users/e2/Documents/a.txt"], &["write", "open", "delete", "truncate", "create", "copy", "clone", "link", "change", bulk::MANY]));
    out.push(with(set(bulk::BULK, &["/Users/e2/Documents/a.txt"], &["rename", "exchangedata"]), ["rename to /tmp/a.txt".to_owned(), "exchangedata to /tmp/a.txt".to_owned()]));
    out.push(with(set(bulk::BULK, &["/Users/e2/Documents/a.txt"], &["open"]), [bulk::COOLING.to_owned(), bulk::UNCOUNTED.to_owned()]));
    out.push(with(set(bulk::BULK, &["/Users/e2/Documents/a.txt"], &["write", "rename", bulk::MANY]), [bulk::WIDE_FAST, bulk::WIDE_SLOW].map(|d| d.reason.to_owned())));
    out.push(with(set(bulk::home::PROTECTED, &["/Users/e2/Documents", "/Users/e2", "/Users/other", "/"], &["delete"]), [bulk::home::HOME.to_owned()]));
    let given = bulk::Renamed { files: bulk::RENAMES, ending: "locked".into(), folder: "/home/dev/app/letters".into() };
    out.push(with(set(bulk::RENAMED, &["/home/dev/app/letters/a.docx"], &["rename"]), [given.detail()]));
    for t in [outside::TERMINAL, outside::SSH_CONNECTION, outside::NEOVIM, outside::EMACS] {
        out.push(set(t, &["/private/tmp/tmux-501/default"], &["connect", "delete", "copy", "rename", "exchangedata", "link"]));
        out.push(with(set(t, &["/opt/homebrew/bin/tmux"], &["signal"]), ["signal TERM".to_owned()]));
    }
    out.push(with(set(outside::LAUNCHD, &["/bin/launchctl"], &["launchctl"]), ["launchctl bootstrap gui/501 x.plist".to_owned(), "launchctl submit".to_owned()]));
    out.push(set(outside::LAUNCHD, &["org.freedesktop.systemd1"], &["connect_out"]));
    out.push(set(outside::SCHEDULED, &["/usr/bin/crontab"], &["crontab", "at", "batch"]));
    out.push(with(set(outside::OTHER_APP, &["/usr/bin/open"], &["open", "osascript", "installer"]), ["open -a Terminal x.command".to_owned(), "osascript -e x".to_owned()]));
    out.push(with(set(outside::OTHER_APP, &["/usr/bin/open"], &["open"]), ["open vnc://192.0.2.1".to_owned(), "open smb://192.0.2.1/share".to_owned()]));
    out.push(set(outside::OTHER_APP, &["/run/user/1000/bus"], &["connect_out"]));
    out.push(set(outside::OTHER_APP, &["/Users/e2/.docker/run/docker.sock"], &["connect"]));
    out.push(set(outside::PLACE, &["/Users/e2/x/app.sock"], &["delete", "bind", "create", "copy", "clone", "mount", "remount"]));
    out.push(with(set(outside::PLACE, &["/Users/e2/x/app.sock"], &["rename", "link", "exchangedata"]), ["rename to /tmp/a.sock".to_owned()]));
    out.push(set(prompt::CHECK, &["/usr/bin/dscl"], &["dscl", "sudo", "security"]));
    out.push(set(prompt::PROMPT, &["/usr/bin/osascript"], &["osascript"]));
    out.push(with(set(prompt::PROMPT, &["/usr/bin/osascript"], &["osascript"]), ["hidden answer".to_owned(), prompt::UNREADABLE.to_owned()]));
    out.push(set(prompt::KEYCHAIN_ITEMS, &["/usr/bin/security"], &["security"]));
    out.push(with(set(prompt::KEYCHAIN_ITEMS, &["/usr/bin/security"], &["security"]), [prompt::ONE_PASSWORD, prompt::LAST_PASSWORD].map(str::to_owned)));
    out.push(with(set(net::NETWORK, &["203.0.113.9:443 (exfil.example)"], &["connect"]), net::CLASSES.map(net::reason).into_iter().chain(addressed::KINDS.map(addressed::Kind::reason)).map(str::to_owned)));
    out.push(with(set(net::NETWORK, &["203.0.113.9:443 (exfil.example)"], &[net::SENT]), net::POTS.map(|pot| net::Amount { pot, bytes: 12_600_000 }.args().join(" "))));
    out.push(with(set(reach::PROTECTED, &["/Applications/Notes.app/Contents/MacOS/Notes"], &["task", "suspend", "exec"]), reach::ROUTES.iter().map(|r| r.name().to_owned())));
    out.push(set(reach::PROTECTED, &["/Applications/Notes.app/Contents/MacOS/Notes"], &["trace", "thread"]));
    out.push(with(set(reach::PROTECTED, &["/opt/homebrew/bin/node"], &["stop"]), ["signal TERM".to_owned(), "signal STOP".to_owned()]));
    out.push(set(input::WATCHED, &["/usr/sbin/screencapture"], &["screencapture", "pbpaste", "screen service", "clipboard service", "input device"]));
    out.push(set(volume::VOLUME, &["/Volumes/Backup/x"], &["open", "write", "create", "truncate", "copy", "rename", "link", "clone", "exchangedata"]));
    out.push(set(volume::SYNCED, &["/Users/e2/Library/Mobile Documents/x"], &["write", "create", "truncate", "copy", "rename", "link", "clone", "exchangedata"]));
    out.push(set(settings::SETTINGS, &["/Library/Preferences/com.apple.alf.plist", "/Library/Preferences/com.apple.SoftwareUpdate.plist", "/Users/e2/x"], &SETTINGS));
    let hosts = [hosts::NEW.to_owned(), format!("{} git.example.com", hosts::NEW), format!("{} git.example.com", hosts::KNOWN), hosts::UNRECORDED.to_owned(), format!("{} no answer", hosts::UNCHECKED), hosts::SUMMARY.to_owned(), format!("{} {}", hosts::SUMMARY, hosts::ACCOUNT)];
    out.push(with(set(hosts::SIGNIN, &["SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"], &["connect"]), hosts));
    out.push(set(elevate::PROTECTED, &["/usr/bin/sudo"], &["sudo", "su", "login", "security_authtrampoline", "authopen", "setid", "run"]));
    out.push(set(privilege::ROOT, &["/usr/bin/mount"], &["sudo", "su", "raise", "connect_out"]));
    out.push(set(Protected { rule: footholds::SIGN_IN_RULE, what: "this machine's SSH server", ..outside::LAUNCHD }, &["127.0.0.1:22"], &["connect_out"]));
    out.push(set(privacy::PROTECTED, &["/Library/Application Support/com.apple.TCC/TCC.db"], &["write", "create", "delete", "rename", "link", "clone", "copy", "truncate", "change", "exchangedata"]));
    out.push(set(lookalike::PROTECTED, &["/Users/e2/.local/bin/guard"], &["write", "create", "rename", "link", "clone", "copy", "exchangedata"]));
    let records = ["/home/e2/.bash_history", "/var/log/auth.log", "/var/log/wtmp", "/var/mail/e2", "/home/e2/.ssh/known_hosts"];
    out.push(set(traces::TRACES, &records, &["open", "delete", "rename", "truncate", "change", "create", "copy", "clone", "link", "exchangedata"]));
    out.push(with(set(traces::TRACES, &["/home/e2/.bash_history"], &["rename"]), ["replaced".to_owned()]));
    out.push(set(evade::EVADE, &["/dev/fd/5"], &["exec_fd"]));
    out.push(with(set(evade::EVADE, &["user.x"], &["setxattr"]), ["70000".to_owned()]));
    out.push(set(modules::MODULE, &["net-pf-29"], &["module"]));
    out.push(with(set(tools::PROGRAM, &["/opt/homebrew/bin/hashcat"], &["exec"]), tools::CLASSES.iter().map(|c| c.name().to_owned()).chain(["something new".to_owned()])));
    out.push(with(set(devices::DEVICE, &["device 8:0", "device 13:64", "device 1:1"], &["open"]), ["raw write".to_owned(), "raw read".to_owned(), "input".to_owned()]));
    out.push(with(set(devices::DEVICE, &["/dev/bpf0"], &["open"]), [devices::mac::PACKET.to_owned()]));
    out.push(with(set(devices::DEVICE, &["/dev/rdisk4"], &["open"]), [devices::mac::DISK.to_owned()]));
    out.push(set(ENVIRON, &["/proc/900/environ", "/proc/900/task/901/auxv"], &["open"]));
    out.push(with(set(DISGUISE, &["/tmp/invoice.pdf\u{202e}app"], &["create", "rename", "exec", "write", "open"]), disguise::TELLS.iter().map(|t| t.name().to_owned())));
    out.push(set(canary::DECOY, &["/Users/e2/.aws/credentials.bak"], &["open", "used"]));
    out
}

/// R-045 protects nothing, so the policy crate has no such constant; its
/// blocks say this (`es_client::feed::block_of`).
/// R-029 protects no file by name, so the feed calls it by its rule alone.
const PRIVATE_KEY: Protected = Protected { what: "private key", ..policy::reads::SCRIPT_READS };
const SCRIPT_TOOL_LOGIN: Protected = Protected { what: "command-line tool's login", ..policy::reads::SCRIPT_READS };
const ENVIRON: Protected = Protected { rule: policy::environ::RULE, what: "protected file", credential: policy::Credential::Files, tier: policy::Tier::Zero };
const DISGUISE: Protected = Protected { rule: policy::disguise::RULE, what: policy::disguise::WHAT, credential: policy::Credential::Files, tier: policy::Tier::Zero };

/// A block of `s`, one for each of its files, events and details, in a session
/// of `kind`, with `outcome`.
pub fn of(s: &Set, kind: AgentKind, outcome: Outcome) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    for file in &s.files {
        for event in &s.events {
            for detail in &s.details {
                // Apple's own ssh is told apart from a program of that name.
                if s.protected == policy::SSH && *event == "open" {
                    let ssh = Block { process: "/usr/bin/ssh".into(), signing_id: Some("com.apple.ssh".into()), platform: true, ..crate::words::tests::block() };
                    let named = Block { rule: s.protected.rule.into(), what: s.protected.what.into(), credential: s.protected.credential.name().into(), tier: 0, ..ssh };
                    out.push(Block { event: (*event).to_owned(), file: (*file).to_owned(), kind, outcome, ..named });
                }
                // Homebrew's own build of the credential's tool, upgraded since it was bound.
                let builds = [(policy::GH_HOSTS, "gh/2.0/bin/gh"), (policy::KUBE, "kubernetes-cli/1.0/bin/kubectl"), (policy::DOCKER, "docker/1.0/bin/docker")];
                if let Some((_, build)) = builds.iter().find(|(p, _)| s.protected == *p && *event == "open") {
                    let program = Block { process: format!("/opt/homebrew/Cellar/{build}"), signing_id: None, platform: false, ..crate::words::tests::block() };
                    let named = Block { rule: s.protected.rule.into(), what: s.protected.what.into(), credential: s.protected.credential.name().into(), ..program };
                    out.push(Block { event: (*event).to_owned(), file: (*file).to_owned(), kind, outcome, ..named });
                }
                out.push(Block {
                    event: (*event).to_owned(),
                    outcome,
                    rule: s.protected.rule.to_owned(),
                    what: s.protected.what.to_owned(),
                    credential: match s.protected.rule {
                        policy::disguise::RULE => "disguise",
                        policy::environ::RULE => "unknown",
                        _ => s.protected.credential.name(),
                    }
                    .into(),
                    tier: u8::from(s.protected.tier == policy::Tier::One),
                    file: (*file).to_owned(),
                    detail: detail.clone(),
                    process: "/bin/zsh".into(),
                    signing_id: Some("com.apple.zsh".into()),
                    kind,
                    outer: (kind.class() == OriginClass::Package).then(|| Outer { kind: AgentKind::ClaudeCode, session: "700.1".into(), outside: None }),
                    ..crate::words::tests::block()
                });
            }
        }
    }
    out
}

/// Every block of every set, in a session of each of `kinds`, with each of
/// `outcomes`.
pub fn blocks(kinds: &[AgentKind], outcomes: &[Outcome]) -> Vec<Block> {
    let sets = sets();
    let mut out = Vec::new();
    for kind in kinds {
        for outcome in outcomes {
            out.extend(sets.iter().flat_map(|s| of(s, *kind, *outcome)));
        }
    }
    out
}

pub const OUTCOMES: [Outcome; 5] = [Outcome::Denied, Outcome::WouldDeny, Outcome::AllowedByException, Outcome::ObservedWhilePaused, Outcome::Told];

/// A block of the probing tripwire's, of an ordinary trip.
pub fn trip(kind: AgentKind, action: model::TripAction) -> Block {
    Block {
        event: control::tripwire::EVENT.into(),
        rule: control::tripwire::EVENT.into(),
        credential: control::tripwire::EVENT.into(),
        what: "a session refused again and again".into(),
        outcome: Outcome::Told,
        kind,
        detail: Some("R-001".into()),
        tripwire: Some(model::Tripped { session: "800.2".into(), kind, action, count: 5, threshold: 5, window_s: 600, processes: 3, from_canary: false, by: None }),
        ..crate::words::tests::block()
    }
}

/// Every file of the policy crate's own source, outside its Windows rules.
pub fn policy_sources() -> Vec<(String, String)> {
    let mut folders = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/src")];
    let mut out = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).expect("the policy sources") {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((path.file_name().unwrap().to_string_lossy().into_owned(), before_its_tests(&text).to_owned()));
            } else if path.is_dir() && path.file_name().is_some_and(|n| n != "win") {
                folders.push(path);
            }
        }
    }
    assert!(out.len() > 30);
    out
}

/// A source file up to the tests it holds. A line that only names a file of
/// tests, `mod name;`, is no end of the code.
pub fn before_its_tests(text: &str) -> &str {
    let tests = text.match_indices("#[cfg(test)]\nmod ").find(|(at, _)| text[*at..].lines().nth(1).is_some_and(|l| l.ends_with('{')));
    tests.map_or(text, |(at, _)| &text[..at])
}

#[test]
fn a_file_of_tests_named_early_does_not_hide_the_code_after_it() {
    let text = "a\n#[cfg(test)]\nmod cputime;\nb\n#[cfg(test)]\nmod tests {\nc\n}\n";
    assert_eq!(before_its_tests(text), "a\n#[cfg(test)]\nmod cputime;\nb\n");
}

/// One command a text names: what follows `guard`, and whether `sudo` is there.
#[derive(Debug)]
pub struct Named {
    pub sudo: bool,
    pub args: Vec<String>,
    pub written: String,
}

/// Words a sentence goes on with after a command it names. Any other word
/// there is taken for an argument, so that a wrong one fails the parser.
const GOES_ON: [&str; 17] = ["adds", "again", "and", "at", "ends", "for", "from", "in", "lets", "lists", "names", "or", "plants", "removes", "says", "shows", "to"];

/// The commands `text` names. A word in capitals, or with the braces a format
/// fills in, stands for a name, and one the parser takes is put for it.
pub fn commands(text: &str) -> Vec<Named> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("guard ") {
        let before = &text[..at];
        let bare = before.strip_suffix("/usr/local/bin/").unwrap_or(before);
        if bare.ends_with(|c: char| c.is_ascii_alphanumeric() || "-_./{}".contains(c)) {
            continue;
        }
        let mut args: Vec<String> = Vec::new();
        for word in shell_words(&text[at + "guard ".len()..]) {
            let word = word.trim_start_matches('[').split('|').next().unwrap_or_default();
            let end = word.find([';', ',', '`', ')', ']', '\n', '\'', '"', '(']).or_else(|| word.ends_with(['.', ':']).then(|| word.len() - 1));
            let whole = &word[..end.unwrap_or(word.len())];
            if whole.is_empty() || GOES_ON.contains(&whole) {
                break;
            }
            let stood = stand_in(whole, args.last().map(String::as_str));
            args.push(stood);
            if end.is_some() {
                break;
            }
        }
        if !args.is_empty() {
            let sudo = bare.trim_end().ends_with("sudo");
            out.push(Named { sudo, written: text[at..].chars().take(60).collect(), args });
        }
    }
    out
}

/// `text` cut at its spaces, but for those in single quotation marks, which
/// are written as `_` and their marks left out.
fn shell_words(text: &str) -> Vec<String> {
    let (mut quoted, mut last, mut one) = (false, ' ', String::new());
    for c in text.chars().take(400) {
        match c {
            // An apostrophe within a word is no quotation mark.
            '\'' if quoted || last == ' ' || last == '/' => quoted = !quoted,
            ' ' if quoted => one.push('_'),
            c => one.push(c),
        }
        last = c;
    }
    one.split(' ').map(str::to_owned).collect()
}

/// A name the parser takes where `word` stands for one.
fn stand_in(word: &str, after: Option<&str>) -> String {
    let stands = word.contains(['{', '$']) || word.bytes().all(|c| c.is_ascii_uppercase());
    match (stands, after) {
        (false, _) => word,
        (_, Some("canaries")) => "off",
        (_, Some("get")) => "records",
        (_, Some("ran")) => "left-pad@1.3.1",
        (_, Some("--run")) => "20261109T193000Z",
        (_, Some("--session" | "resume")) => "812.3",
        (_, Some("pause" | "--for")) => "15m",
        (_, Some("add" | "remove")) => "platform:com.apple.mdworker",
        (_, Some("--host")) => "example.com",
        (_, Some("-n")) => "20",
        (_, Some("--tool")) => "node",
        _ => "/Users/e2/.npmrc",
    }
    .to_owned()
}

/// Why `n` would not work as it is written on `platform`, if it would not.
fn why_wrong(n: &Named, platform: policy::Platform) -> Option<String> {
    use crate::cli::{Command, parse};
    let why = match parse(&n.args, platform) {
        Err(e) => e.lines().next().unwrap_or_default().to_owned(),
        Ok(Command::Unknown(_)) => "it is no command".to_owned(),
        Ok(c) if c.only_as_root(platform) && !n.sudo => "it is root's alone, and has no sudo".to_owned(),
        Ok(_) => return None,
    };
    Some(format!("{platform:?} {:?}, in {:?}: {why}", n.args, n.written))
}

/// Why each command `text` names that would not work as it is written on
/// `platform` would not.
pub fn wrong_commands(text: &str, platform: policy::Platform) -> Vec<String> {
    commands(text).iter().filter_map(|n| why_wrong(n, platform)).collect()
}

/// The text of every string a source file holds, outside its tests.
pub fn strings(source: &str) -> Vec<String> {
    let code = source.split("#[cfg(test)]\nmod tests").next().unwrap_or_default().split("#[cfg(test)]\npub(crate) mod tests").next().unwrap_or_default();
    let mut out = Vec::new();
    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.peek() == Some(&'/') => while chars.next_if(|c| *c != '\n').is_some() {},
            '\'' if chars.peek() == Some(&'"') => {
                chars.next();
            }
            '"' => {
                let mut text = String::new();
                while let Some(c) = chars.next().filter(|c| *c != '"') {
                    match (c, chars.peek()) {
                        ('\\', Some('\n')) => while chars.next_if(|c| c.is_whitespace()).is_some() {},
                        ('\\', _) => text.extend(chars.next().map(|c| if c == 'n' { '\n' } else { c })),
                        _ => text.push(c),
                    }
                }
                out.push(text);
            }
            _ => {}
        }
    }
    out
}

#[test]
fn every_protected_thing_has_a_sample() {
    let known: Vec<(&str, &str)> = sets().iter().map(|s| (s.protected.rule, s.protected.what)).collect();
    let mine = include_str!("samples.rs");
    let mut seen = 0;
    for (file, code) in policy_sources() {
        for part in code.split("const ").skip(1) {
            let Some((name, rest)) = part.split_once(": Protected = ") else { continue };
            assert!(rest.starts_with("Protected {"), "{file} {name}");
            assert!([',', ']'].iter().any(|end| mine.contains(&format!("{name}{end}"))), "{file}: {name} has no sample here");
            seen += 1;
        }
    }
    assert!(seen > 60 && known.len() > 60, "{seen} {}", known.len());
}

/// Each source that words something for a person or an agent, and the system
/// its words are for.
fn worded_sources() -> Vec<(String, policy::Platform, String)> {
    use policy::Platform::{Linux, MacOs};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let elsewhere = ["packaging/guard-setup.sh", "packaging/linux/guard-setup.sh", "crates/control/src/tripwire.rs", "crates/linux-client/src/feed.rs", "crates/es-client/src/feed.rs"];
    let mut files: Vec<std::path::PathBuf> = elsewhere.map(|f| root.join(f)).to_vec();
    let mut folders = vec![root.join("crates/guard/src"), root.join("app/Sources")];
    while let Some(dir) = folders.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            match path.is_dir() {
                true => folders.push(path),
                false if (name.ends_with(".rs") || name.ends_with(".swift")) && !["samples.rs", "windows.rs", "fuzz_tests.rs"].contains(&name.as_str()) => files.push(path),
                false => {}
            }
        }
    }
    let read = |f: std::path::PathBuf| {
        let name = f.strip_prefix(&root).unwrap().to_string_lossy().into_owned();
        let linux = name.contains("linux") || name.contains("control") || name.ends_with("/network.rs") || name.ends_with("/set.rs");
        let text = std::fs::read_to_string(&f).unwrap();
        (name, if linux { Linux } else { MacOs }, text)
    };
    files.into_iter().map(read).collect()
}

/// A command the source names in passing, cut to the words that are its own:
/// its name, its verb, and what is written as a flag, a name in capitals or
/// what a format fills in.
fn in_passing(mut n: Named) -> Option<Named> {
    use crate::cli::{Command, parse};
    let known = |p| !matches!(parse(&n.args[..1], p), Ok(Command::Unknown(_)));
    if !known(policy::Platform::MacOs) && !known(policy::Platform::Linux) {
        return None;
    }
    let verbs = ["resume", "list", "on", "off", "reader", "add", "remove"];
    let own = |a: &String| a.starts_with('-') || a.contains(|c: char| c.is_ascii_digit() || "/:".contains(c)) || verbs.contains(&a.as_str()) || a.contains("example.com") || a == "node";
    let kept = 1 + n.args[1..].iter().take_while(|a| own(a)).count();
    // A setting and its value are any words.
    if n.args[0] == "set" {
        return Some(n);
    }
    n.args.truncate(kept);
    // The name alone of one that takes an argument names it and gives no
    // command to run.
    (kept > 1 || !["allow", "revoke", "pause", "canaries", "hook"].contains(&n.args[0].as_str())).then_some(n)
}

#[test]
fn every_command_the_source_names_works_as_written() {
    let (mut wrong, mut seen) = (Vec::new(), 0);
    for (file, platform, source) in worded_sources() {
        let texts = if file.ends_with(".sh") { source.lines().filter(|l| !l.trim_start().starts_with('#')).map(str::to_owned).collect() } else { strings(&source) };
        for text in texts.iter().filter(|t| !t.starts_with("usage: ") && !t.starts_with("guard ")) {
            // One that gives the installed program's whole path is Linux's, as
            // is the network's own view.
            let platform = match text {
                t if t.contains("/usr/local/bin/guard ") || t.contains("guard network") => policy::Platform::Linux,
                t if t.starts_with("on macOS ") => policy::Platform::MacOs,
                _ => platform,
            };
            for n in commands(text).into_iter().filter_map(in_passing) {
                seen += 1;
                wrong.extend(why_wrong(&n, platform).map(|w| format!("{file}: {w}")));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {seen}:\n{}", wrong.len(), wrong.join("\n"));
    assert!(seen > 80, "{seen}");
}

pub const PLATFORMS: [policy::Platform; 2] = [policy::Platform::MacOs, policy::Platform::Linux];

/// Every text Guard shows of `b` on `platform`, each with what shows it.
pub fn texts_of(b: &Block, platform: policy::Platform) -> Vec<(&'static str, String)> {
    let home = Some("/Users/e2");
    let (title, body) = crate::words::notification_on(b, home, platform);
    let mut out = vec![("title", title), ("body", body), ("log line", crate::words::log_line_on(b, home, platform)), ("log entry", crate::words::log_entry(b, home, platform, false)), ("agent", crate::words::agent_message(b, home))];
    out.extend(crate::words::allow_hint_on(b, home, platform).map(|h| ("allow hint", h)));
    out.extend(crate::grant::refusal(b).map(|r| ("no exception", format!("{r}."))));
    out.extend(crate::words::reason(b, platform).map(|r| ("why", format!("Why: {r}."))));
    out
}

/// Every reason the analyser gives, as its own source words it, with what it
/// adds of ordinary work that looks the same.
pub fn analysers_reasons() -> Vec<(String, String)> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../analyse/src/alert.rs");
    let source = std::fs::read_to_string(path).expect("the analyser's reasons");
    let arms = |function: &str, end: &str| -> Vec<(String, String, Vec<String>)> {
        let body = source.split_once(function).and_then(|(_, rest)| rest.split_once(end)).expect("the function").0;
        let of = |arm: &str| {
            let (name, rest) = arm.split_once(", ").expect("a detector and its arm");
            let (number, code) = rest.split_once(')').expect("the arm's number");
            (name.to_owned(), number.to_owned(), strings(code))
        };
        body.split("(Detector::").skip(1).map(of).collect()
    };
    let reasons = arms("let text = match (h.detector, h.arm) {", "\n    };\n");
    let mut ordinary = arms("pub fn ordinary(", "\n}\n");
    let mut out = Vec::new();
    for (name, number, said) in &reasons {
        let id = name.chars().fold(String::new(), |s, c| if c.is_uppercase() && !s.is_empty() { format!("{s}_{}", c.to_ascii_lowercase()) } else { format!("{s}{}", c.to_ascii_lowercase()) });
        let [said, _, many] = &said[..] else { panic!("a reason, and what it counts, one and many: {name} {said:?}") };
        let counted = if many.contains("{n}") { many.replace("{n}", "12") } else { format!("12 {many}") };
        let mut reason = said.replacen("{}", &counted, 1).replace("{}", "who is signed in, what runs and the network");
        let has = |n: &str| reasons.iter().any(|(d, a, _)| d == name && a == n);
        if let Some(i) = ordinary.iter().position(|(d, n, _)| d == name && (n == number || number == "_" && !has(n))) {
            reason = format!("{reason} {}", ordinary.remove(i).2[0]);
        }
        out.push((id, reason));
    }
    assert!(ordinary.is_empty(), "added to no reason: {ordinary:?}");
    out
}

/// What the analyser sends, told and paused, with every reason it gives.
pub fn analyser_blocks() -> Vec<Block> {
    let reasons: Vec<String> = analysers_reasons().into_iter().map(|(_, reason)| reason).collect();
    let reason = |i: usize| reasons[i % reasons.len()].clone();
    let mut out: Vec<Block> = control::alert::DETECTORS
        .iter()
        .enumerate()
        .map(|(i, detector)| {
            let alert = control::alert::Alert {
                id: i as u64 + 1,
                ts: "2026-12-18T10:00:00.000000Z".into(),
                run: "20261218T095959Z".into(),
                session: "800.2".into(),
                kind: AgentKind::ClaudeCode,
                outer: None,
                uid: 501,
                detector: (*detector).into(),
                rule: control::alert::ALERT_RULE.into(),
                state: control::alert::AlertState::Told,
                techniques: vec!["T1033".into()],
                reason: reason(i),
                count: 6,
                threshold: 6,
                evidence: vec![],
            };
            control::intake::block(&alert, "2026-12-18T10:00:00.000000Z", 1_794_259_925_000)
        })
        .collect();
    let template = out[0].clone();
    for (kind, reason) in FEW_KINDS.into_iter().flat_map(|k| reasons.iter().map(move |r| (k, r))) {
        let mut told = Block { kind, ..template.clone() };
        told.analyser.as_mut().unwrap().reason = reason.clone();
        let mut paused = trip(kind, model::TripAction::Paused);
        paused.rule = control::alert::HOLD_RULE.into();
        paused.detail = Some(reason.clone());
        paused.tripwire.as_mut().unwrap().by = Some("discovery_burst".into());
        out.extend([told, paused]);
    }
    out
}

/// The texts that are of no block: of trips, notices, touches, logins, the
/// summary and Guard's own replies.
pub fn other_texts(platform: policy::Platform) -> Vec<(&'static str, String)> {
    use crate::notify::{Grouper, Notice};
    let mut out = Vec::new();
    for action in [model::TripAction::Told, model::TripAction::Paused, model::TripAction::Stopped] {
        for kind in KINDS {
            out.extend(texts_of(&trip(kind, action), platform));
            let mut decoy = trip(kind, action);
            decoy.detail = Some(policy::canary::RULE.into());
            decoy.tripwire.as_mut().unwrap().from_canary = true;
            out.extend(texts_of(&decoy, platform));
        }
        let view = control::protocol::TripView { session: "800.2".into(), kind: AgentKind::ClaudeCode, action, count: 5, unix_ms: 1_000, uid: 501, processes: 3, held: true, from_canary: false, by: None };
        out.push(("trip line", crate::words::trip_line_on(&view, platform, false)));
    }
    for b in analyser_blocks() {
        let (title, body) = crate::words::notification_on(&b, None, platform);
        assert!(crate::words::analyser_words(&b).is_some());
        out.extend([("title", title), ("body", body), ("log line", crate::words::log_line_on(&b, None, platform))]);
    }
    for example in [include_str!("../../analyse/src/outside.example.json"), include_str!("../../analyse/src/startup.example.json")] {
        let outside: crate::timeline::OutsideLine = serde_json::from_str(example).unwrap();
        out.push(("log line", crate::words::outside_alert_line(&outside, 1_000, None)));
    }
    out.push(("reply", crate::words::outside_line(&control::protocol::AnalyserStatus { outside: 2, ..Default::default() }).unwrap()));
    let missing = control::protocol::DecisionLogStatus { written: Some(9), dropped: Some(1), lost: Some(2), kernel: Some(4), late: Some(3), late_refused: Some(3), held_back: Some(1_200) };
    out.push(("reply", crate::words::log_missing_line(Some(&missing), "observe").unwrap()));
    out.push(("reply", crate::words::log_held_back_line(Some(&missing)).unwrap()));
    let notices = [
        Notice::Stopped,
        Notice::Back,
        Notice::Degraded("Your private files are protected, but an agent with root could stop Guard. To see why, run guard status.".into()),
        Notice::NotWatching,
        Notice::Refused("x".into()),
        Notice::Watching,
    ];
    for (title, body) in notices.iter().map(|n| n.words_on(platform)) {
        out.extend([("title", title), ("body", body)]);
    }
    let mut g = Grouper::on(Some("/Users/e2".into()), platform);
    let now = std::time::Instant::now();
    let mut seq = 0;
    for s in 0..60 {
        for action in OUTCOMES {
            seq += 1;
            g.decide(&Block { seq, session: format!("{s}.{seq}"), outcome: action, ..crate::words::tests::block() }, now);
        }
    }
    let (title, body) = g.summary(now + crate::notify::WINDOW).expect("a summary of what was held");
    out.extend([("title", title), ("body", body)]);
    let words: [&'static str; 8] = [
        crate::words::SESSION_ID,
        crate::words::RUN_ID,
        crate::words::RUN_ROOT_ONLY,
        crate::words::FINDINGS_ROOT_ONLY,
        crate::words::ANALYSER_NO_EXCEPTION,
        crate::words::SETTINGS_REFUSED_IN_SCRIPT,
        control::tripwire::RESUME_NOT_ROOT,
        crate::cli::TRIPWIRE_USAGE,
    ];
    out.extend(words.into_iter().filter(|w| platform != policy::Platform::MacOs || *w != control::tripwire::RESUME_NOT_ROOT).filter(|w| !w.starts_with("usage")).map(|w| ("reply", w.to_owned())));
    let asked = crate::ran::asked("left-pad@1.3.1").unwrap();
    out.extend([("reply", crate::ran::root_only(&asked)), ("reply", crate::ran::unanswered("There was no decision log to read."))]);
    if platform == policy::Platform::MacOs {
        out.push(("reply", control::tripwire::RESUME_ON_MACOS.to_owned()));
    } else {
        out.push(("reply", crate::words::NETWORK_ROOT_ONLY.to_owned()));
    }
    out
}

#[test]
fn every_command_a_message_names_works_as_written_on_the_system_it_is_shown_on() {
    let mut seen = 0;
    for platform in PLATFORMS {
        let mut wrong = std::collections::BTreeSet::new();
        let mut check = |(shown, text): &(&'static str, String)| {
            seen += commands(text).len();
            wrong.extend(wrong_commands(text, platform).into_iter().map(|w| format!("{shown}: {w}")));
        };
        other_texts(platform).iter().for_each(&mut check);
        for b in blocks(&FEW_KINDS, &OUTCOMES) {
            texts_of(&b, platform).iter().for_each(&mut check);
        }
        let wrong: Vec<String> = wrong.into_iter().collect();
        assert!(wrong.is_empty(), "{platform:?}, {}:\n{}", wrong.len(), wrong.iter().take(40).cloned().collect::<Vec<_>>().join("\n"));
    }
    assert!(seen > 200, "{seen}");
}

#[test]
fn a_wrong_command_is_seen() {
    use policy::Platform::{Linux, MacOs};
    for (text, linux, mac) in [
        ("To continue it: guard tripwire resume 812.3.", true, false),
        ("To continue it: sudo guard tripwire resume 812.3.", false, false),
        ("To see them, run guard logs.", true, true),
        ("To see them, run guard log -n 2000.", true, true),
        ("To see them, run guard log --findings.", true, true),
        ("Run /usr/local/bin/guard pause now.", true, true),
        ("Run guard allow --host example.com.", true, false),
        ("Run guard pause 9h.", true, true),
        ("To see them, run guard log.", false, false),
    ] {
        assert_eq!((wrong_commands(text, Linux).len() == 1, wrong_commands(text, MacOs).len() == 1), (linux, mac), "{text}");
        assert_eq!(commands(text).len(), 1, "{text}");
    }
}

/// What is wrong with a text the developer reads, if anything is.
fn wrong_to_say(text: &str) -> Option<&'static str> {
    if text.contains("has a reason to") {
        return Some("says what no session has a reason to do, which Guard cannot know");
    }
    if text.contains("the user") {
        return Some("tells the reader of the user, who is the reader");
    }
    if text.contains("Tier ") || text.contains("tier ") {
        return Some("names a tier, which only Guard's own rules use");
    }
    let sentences = [". ", ".) ", "? "].iter().flat_map(|end| text.match_indices(end).map(|(at, e)| &text[at + e.len()..]));
    for next in sentences {
        let named = ["guard ", "launchd ", "systemd "].iter().any(|name| next.starts_with(name));
        if next.starts_with(|c: char| c.is_ascii_lowercase()) && !named {
            return Some("starts a sentence in lower case");
        }
    }
    None
}

#[test]
fn what_the_developer_is_told_is_true_and_told_to_them() {
    let mut wrong = std::collections::BTreeMap::new();
    let mut seen = 0;
    for platform in PLATFORMS {
        let mut check = |(shown, text): (&'static str, String)| {
            seen += 1;
            if let Some(why) = wrong_to_say(&text).filter(|_| shown != "agent") {
                wrong.entry((shown, why)).or_insert(text);
            }
        };
        blocks(&FEW_KINDS, &OUTCOMES).iter().flat_map(|b| texts_of(b, platform)).for_each(&mut check);
        other_texts(platform).into_iter().for_each(&mut check);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(seen > 50_000, "{seen}");
    // What the test is for: each was said to someone.
    for said in [
        "It was refused: no session has a reason to become root.",
        "It was let through, and the user was told.",
        "No exception is offered: this is a Tier 0 file.",
        "The last was cat. nothing was stopped.",
    ] {
        assert!(wrong_to_say(said).is_some(), "{said}");
    }
}

use crate::saying::{AGENTS_BODY_LEN, BANNER_LEN, AGENTS_TITLE_LEN, BODY_LEN, TITLE_LEN};

/// What an alert may open with: what came of it.
const OUTCOMES_SAID: [&str; 7] = [
    "Guard allowed it. ",
    "Your exception allowed it. ",
    "Guard is paused, so it was allowed. ",
    "Guard is only observing, so nothing was stopped. ",
    "Guard could not stop this one. ",
    "That file held no real secret. ",
    "The password was a fake and opens nothing. ",
];

/// What is wrong with an alert as an alert, if anything is.
fn wrong_as_an_alert(title: &str, body: &str) -> Option<String> {
    let text = format!("{title}. {}", commands(body).iter().fold(body.to_owned(), |t, c| t.replace(c.written.as_str(), "")));
    let words: Vec<&str> = text.split(|c: char| !(c.is_alphanumeric() || c == '-')).collect();
    const BANNED: [&str; 14] =
        ["session", "sessions", "tier", "rule", "refused", "blocked", "denied", "observed", "recorded", "noted", "inode", "guardd", "exec", "tripwire"];
    if let Some(w) = words.iter().find(|w| BANNED.contains(&w.to_lowercase().as_str())) {
        return Some(format!("says {w}"));
    }
    let numbered = |w: &str, head: &str| w.strip_prefix(head).is_some_and(|n| n.len() >= 3 && n.bytes().all(|c| c.is_ascii_digit()));
    if let Some(w) = words.iter().find(|w| numbered(w, "R-") || numbered(w, "T")) {
        return Some(format!("names {w}"));
    }
    if text.contains(['\u{2013}', '\u{2014}', '\n']) || body.contains("  ") || title.ends_with('.') || !(body.ends_with('.') || commands(body).last().is_some_and(|c| body.ends_with(&c.written))) {
        return Some("is not one plain line".to_owned());
    }
    if title.chars().count() > TITLE_LEN || body.chars().count() > BODY_LEN {
        return Some("is too long".to_owned());
    }
    // Reading the log comes before a command that changes something.
    let named = commands(body);
    let looks = |c: &Named| c.written.split_whitespace().nth(1) == Some("log");
    (named.iter().skip_while(|c| looks(c)).count() > 1).then(|| "names more than one command".to_owned())
}

#[test]
fn every_alert_follows_the_one_pattern() {
    let mut wrong = std::collections::BTreeMap::new();
    let (mut seen, told) = (0, told_blocks());
    for platform in PLATFORMS {
        let mut said = std::collections::HashSet::new();
        for b in blocks(&KINDS, &OUTCOMES).iter().chain(&told).chain(&analyser_blocks()) {
            let (title, body) = crate::words::notification_on(b, Some("/Users/e2"), platform);
            seen += 1;
            if !said.insert((title.clone(), body.clone(), b.outcome == Outcome::Denied, crate::saying::who(b))) {
                continue;
            }
            let agents = b.kind.class() == model::OriginClass::Agent;
            let why = wrong_as_an_alert(&title, &body)
                .or_else(|| (agents && (title.replace("would have been", "was").chars().count() > AGENTS_TITLE_LEN || body.chars().count() > AGENTS_BODY_LEN)).then(|| "is too long for an agent's".to_owned()))
                .or_else(|| (crate::words::analyser_words(b).is_none() && !title.starts_with(&crate::saying::who(b))).then(|| "does not say who first".to_owned()))
                .or_else(|| {
                    let let_through = b.outcome != Outcome::Denied && crate::words::analyser_words(b).is_none();
                    let opens = OUTCOMES_SAID.iter().any(|o| body.starts_with(o));
                    // Where even that would push what to do out of a banner, it comes second.
                    let opens = opens || body.chars().count() > BANNER_LEN && OUTCOMES_SAID.iter().any(|o| body.contains(&format!(". {o}")));
                    (let_through && !opens && !(b.rule == policy::broker::RULE && b.event == "connect")).then(|| "does not open with what came of it".to_owned())
                });
            if let Some(why) = why {
                wrong.entry(why).or_insert(format!("{} by {}: {title}: {body}", b.rule, b.event));
            }
        }
        let others = other_texts(platform);
        for pair in others.windows(2).filter(|p| p[0].0 == "title" && p[1].0 == "body") {
            seen += 1;
            if let Some(why) = wrong_as_an_alert(&pair[0].1, &pair[1].1) {
                wrong.entry(why).or_insert(format!("{}: {}", pair[0].1, pair[1].1));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(seen > 100_000, "{seen}");
    for (title, body) in [
        ("Claude Code was stopped", "Nothing was read in this session."),
        ("Claude Code was stopped", "Nothing was read, under R-001."),
        ("Claude Code was stopped", "It looks like T1033."),
        ("Refused a read", "Nothing was read."),
        ("Claude Code was stopped", "Nothing was read"),
        ("Claude Code was stopped", "Run guard log. Then run guard status."),
    ] {
        assert!(wrong_as_an_alert(title, body).is_some(), "{title}: {body}");
    }
    assert!(wrong_as_an_alert("A".repeat(TITLE_LEN + 1).as_str(), "Nothing.").is_some());
    assert!(wrong_as_an_alert("Claude Code was stopped", &format!("{}.", "a".repeat(BODY_LEN))).is_some());
}

/// The alerts of a decoy touched outside every session and of a login, each
/// with names as long as it repeats, made one at a time.
fn longest_of_the_rest() -> impl Iterator<Item = (String, String)> {
    let long = |head: &str| format!("{head}{}", "a".repeat(200));
    let touch = move |event: &str| control::protocol::Touch {
        event: event.into(),
        process: long("/tmp/"),
        parent: Some(long("/opt/")),
        file: long("/Users/e2/.config/"),
        last_today: true,
        ..crate::words::tests::touch()
    };
    let login = |source: String| control::protocol::Login { unix_ms: 1, user: "u".repeat(200), uid: Some(501), source };
    ["used", "open", "rename", "delete"].into_iter().map(move |e| crate::words::touch_notification(&touch(e), Some("/Users/e2"))).chain(["".to_owned(), "h".repeat(200)].into_iter().map(move |s| crate::words::login_notification(&login(s))))
}

/// A banner shows about the first [`BANNER_LEN`] characters of a body and cuts
/// the rest, so what to do ends before that, whatever else has to come after it.
#[test]
fn what_to_do_is_never_cut_off_by_a_banner() {
    let mut late = std::collections::BTreeMap::new();
    let mut seen = 0;
    for platform in PLATFORMS {
        let mut all: Vec<Block> = blocks(&KINDS, &OUTCOMES).into_iter().chain(told_blocks()).chain(analyser_blocks()).collect();
        for action in [model::TripAction::Told, model::TripAction::Paused, model::TripAction::Stopped] {
            for kind in KINDS {
                let mut decoy = trip(kind, action);
                decoy.tripwire.as_mut().unwrap().from_canary = true;
                all.extend([trip(kind, action), decoy]);
            }
        }
        for mut b in all {
            // As long as names get, so that the shortest is not what is held.
            if b.file.starts_with("/Users/e2/") {
                b.file = format!("/Users/e2/{}/{}", "d".repeat(60), b.file.rsplit('/').next().unwrap());
            }
            crate::saying::STEP.take();
            let (title, body) = crate::words::notification_on(&b, Some("/Users/e2"), platform);
            let step = crate::saying::STEP.take();
            seen += usize::from(!step.is_empty());
            let end = body.find(&step).map(|at| body[..at + step.len()].chars().count()).expect("what to do is in the body");
            if end > BANNER_LEN {
                late.entry(title).or_insert((end, body));
            }
        }
        for (_, body) in other_texts(platform).into_iter().filter(|(shown, _)| *shown == "body") {
            for c in commands(&body) {
                let written = c.written.split(". ").next().unwrap();
                let end = body.find(written).map(|at| body[..at + written.len()].chars().count()).unwrap();
                // How to look further, or to let it go on, once what to do is said.
                let sentence = body[..body.find(written).unwrap()].rsplit(". ").next().unwrap();
                let further = sentence.starts_with("To see what it ran: ") || sentence.starts_with("To let it go on: ");
                let last = further || body.ends_with(" log shows what it tried.") || body.ends_with(" log shows what it did.");
                if end > BANNER_LEN && !last {
                    late.entry(body.clone()).or_insert((end, c.written));
                }
            }
        }
    }
    for (title, body) in longest_of_the_rest() {
        let step = crate::saying::STEP.take();
        let end = body.find(&step).map(|at| body[..at + step.len()].chars().count()).expect("what to do is in the body");
        assert!(!step.is_empty() && end <= BANNER_LEN, "{title}: {body}");
        assert_eq!(wrong_as_an_alert(&title, &body), None, "{title}: {body}");
    }
    assert!(late.is_empty(), "{}: {:#?}", late.len(), late.iter().take(12).collect::<Vec<_>>());
    assert!(seen > 100_000, "{seen}");
}

/// Each order is taken only where the one before it would push what to do past
/// a banner's end, and none leaves a part out.
#[test]
fn a_body_keeps_every_part_whichever_comes_first() {
    let part = |c: char, n: usize| format!("{}.", c.to_string().repeat(n - 1));
    let shown = |came: usize, how: usize, step: usize| crate::saying::laid_out(&part('C', came), &part('H', how), &part('S', step));
    let order = |body: &str| body.split(' ').map(|p| p.chars().next().unwrap()).collect::<String>();
    // The spaces between count: 178 and two of them are the 180 a banner shows.
    for (came, how, step, want) in [(60, 60, 58, "CHS"), (60, 60, 59, "CSH"), (60, 200, 119, "CSH"), (60, 200, 120, "SCH")] {
        let body = shown(came, how, step);
        assert_eq!((order(&body).as_str(), body.len()), (want, came + how + step + 2), "{body}");
    }
    assert_eq!(crate::saying::laid_out("C.", "H.", ""), "C. H.");
}

/// What the analyser saw comes before what Guard did about it, and a paused
/// session's way on comes last: cut short, the alert still says why.
#[test]
fn an_analysers_alert_says_what_was_seen_before_anything_else() {
    let mut seen = 0;
    for platform in PLATFORMS {
        for b in analyser_blocks().iter().chain(&KINDS.map(|k| trip(k, model::TripAction::Paused))) {
            let (title, body) = crate::words::notification_on(b, Some("/Users/e2"), platform);
            assert_eq!(wrong_as_an_alert(&title, &body), None, "{title}: {body}");
            let at = |what: &str| body.find(what).unwrap_or(usize::MAX);
            let (did_not, why) = (at("Guard did not stop it."), body.find(['.', '…']).unwrap());
            if b.analyser.is_some() || b.rule == control::alert::HOLD_RULE {
                assert!(["In a", "It ", "After "].iter().any(|s| body.starts_with(s)), "{body}");
                assert!(!body.contains("this session") && !body.contains("it it") && why <= 100 * 3, "{body}");
                assert!(b.rule == control::alert::HOLD_RULE || why < did_not && did_not != usize::MAX && did_not < at("To see what it ran"), "{body}");
            }
            if b.tripwire.is_some() {
                let (look, resume) = (at("guard log for what it tried."), at("To let it go on: "));
                assert!(why < look && look < resume && resume != usize::MAX, "{body}");
                assert!(body[..look].chars().count() < BANNER_LEN && body[resume..].contains("tripwire resume 800.2"), "{body}");
            }
            seen += 1;
        }
    }
    assert!(seen > 400, "{seen}");
}

/// Said of something the user opened, "opened" twice over reads as a slip, and
/// is how a decoy, another app, an input device and a file as root once read.
#[test]
fn nothing_opened_is_said_to_have_opened_something() {
    let mut seen = 0;
    for b in blocks(&[AgentKind::Content], &OUTCOMES).iter().chain(told_blocks().iter().filter(|b| b.kind == AgentKind::Content)) {
        for platform in PLATFORMS {
            let (title, _) = crate::words::notification_on(b, None, platform);
            assert!(!title.contains("opened opened"), "{} by {}: {title}", b.rule, b.event);
            seen += usize::from(title.starts_with("Something you opened"));
        }
    }
    assert!(seen > 1_000, "{seen}");
}

/// An attacker's act must not be reassured away with an ordinary one's words.
/// Apple's ssh, by its signature, tries each key file at every run, and one it
/// was refused was not read: nothing else Guard sees is known to be harmless.
#[test]
fn only_what_guard_saw_to_be_harmless_is_called_so() {
    let (mut harmless, mut seen) = (0, 0);
    for b in blocks(&KINDS, &OUTCOMES).iter().chain(&told_blocks()) {
        for platform in PLATFORMS {
            let (title, body) = crate::words::notification_on(b, None, platform);
            let known = b.rule == "R-002"
                && b.event == "open"
                && b.credential == "ssh_key"
                && b.outcome == Outcome::Denied
                && b.platform
                && b.signing_id.as_deref() == Some("com.apple.ssh")
                && matches!(b.kind.class(), model::OriginClass::Agent | model::OriginClass::Remote);
            let said = body.to_lowercase();
            assert_eq!(said.contains("harmless"), known, "{} by {}: {title}: {body}", b.rule, b.event);
            assert!(!["usually", "ordinary", "normal"].iter().any(|w| said.contains(w)) || known, "{title}: {body}");
            harmless += usize::from(known);
            seen += 1;
        }
    }
    assert!(harmless > 0 && seen > 100_000, "{harmless} of {seen}");
}

/// What an agent does at ordinary work and an attacker does as well is given
/// no word of how worried to be, or the ordinary thing that looks the same.
#[test]
fn what_guard_cannot_judge_is_not_judged() {
    let mut found = std::collections::BTreeSet::new();
    for b in blocks(&[AgentKind::ClaudeCode], &OUTCOMES).iter().chain(told_blocks().iter().filter(|b| b.kind == AgentKind::ClaudeCode)) {
        for platform in PLATFORMS {
            let (title, body) = crate::words::notification_on(b, None, platform);
            let acts = [
                "to a new address", "scheduling a job", "scheduled a job", "a background service", "a screenshot", "your clipboard", "on your PATH", "to a new host",
                "a shell profile", "using sudo", "used sudo", "becoming root", "became root",
            ];
            if let Some(act) = acts.into_iter().find(|a| title.contains(a)) {
                found.insert(act);
                assert!(!body.contains("unusual") && !body.contains("harmless"), "{title}: {body}");
            }
        }
    }
    assert!(found.len() >= 9, "{found:?}");
}

/// The address may be one that code from outside chose.
#[test]
fn a_connection_is_offered_an_exception_only_after_a_word_to_check_it() {
    let mut seen = 0;
    for b in blocks(&KINDS, &OUTCOMES).iter().filter(|b| b.rule == policy::net::RULE) {
        for platform in PLATFORMS {
            let hint = crate::words::allow_hint_on(b, None, platform);
            let log = hint.iter().map(|h| crate::words::offered(b, h, "8 hours"));
            let (title, body) = crate::words::notification_on(b, None, platform);
            for text in [title, body, crate::words::log_line_on(b, None, platform)].into_iter().chain(log) {
                let Some(at) = text.find("guard allow --host") else { continue };
                assert!(text[..at].contains(crate::words::CHECK_ADDRESS), "{text}");
                seen += 1;
            }
        }
    }
    assert!(seen >= 2, "{seen}");
}

/// Each thing a rule covers and each way of doing it, with what an alert says
/// was done, what came of it where it was stopped, how worried to be, and what
/// to do where it was stopped and where it was not; `after` marks one a system
/// reports only once it is done. What is looked at in an alert is checked by
/// eye; this holds what was found right.
fn table() -> String {
    use policy::Platform::{Linux, MacOs};
    let every = |s: &Set| !ON_A_FILE.iter().all(|e| s.events.contains(e)) || [policy::AWS, policy::SSH, policy::reads::COMMAND_HISTORY].contains(&s.protected);
    let mut all: Vec<Block> = sets().iter().flat_map(|s| of(s, AgentKind::ClaudeCode, Outcome::Told).into_iter().filter(|b| every(s) || b.event == "open").collect::<Vec<_>>()).collect();
    // The kinds of start-up and settings file, which the daemons name each by.
    for (what, _) in policy::persist::FILE_KINDS {
        all.push(Block { rule: policy::persist::PLANTING.rule.into(), credential: policy::persist::PLANTING.credential.name().into(), what: (*what).into(), event: "write".into(), file: "/etc/x".into(), ..crate::words::tests::block() });
    }
    let mut rows: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    // Those of a decoy and of a disguised name have an alert of their own.
    for b in all.iter().filter(|b| ![policy::canary::RULE, policy::disguise::RULE].contains(&b.rule.as_str())) {
        let on = if b.rule == policy::traces::RULE { Linux } else { MacOs };
        let act = |platform, outcome| crate::words::act_of(&Block { outcome, ..b.clone() }, Some("/Users/e2"), platform).0.row().replace("/usr/local/bin/guard", "guard");
        let (stopped, done) = (act(on, Outcome::Denied), act(on, Outcome::Told));
        let said = if stopped == done { stopped } else { format!("{stopped} || {done}") };
        let after = [(MacOs, " (after, macOS)"), (Linux, " (after, Linux)")].map(|(p, m)| if crate::words::reported_after(b, p) { m } else { "" }).concat();
        let detail = b.detail.as_deref().filter(|_| b.what != policy::reach::PROTECTED.what && b.what != policy::tamper::GUARD_SELF.what).map_or_else(String::new, |d| format!(" [{d}]"));
        let events = rows.entry(format!("{} {}", b.rule, said)).or_default();
        let event = format!("{}{detail}{after}", b.event);
        if !events.contains(&event) {
            events.push(event);
        }
    }
    rows.into_iter().map(|(said, events)| format!("{said}\n    {}\n", events.join(", "))).collect()
}

#[test]
fn what_came_of_each_act_and_how_worried_to_be_are_as_they_were_checked() {
    let (held, now) = (include_str!("alerts.txt"), table());
    if let Ok(to) = std::env::var("GUARD_WRITE_ALERTS") {
        std::fs::write(to, &now).unwrap();
    }
    let only = |a: &str, b: &str| a.lines().filter(|l| !b.lines().any(|m| m == *l)).map(str::to_owned).collect::<Vec<_>>().join("\n");
    assert!(held == now, "no longer said:\n{}\nsaid now:\n{}", only(held, &now), only(&now, held));
}

/// A program, a file, a host or an app that a session names is always in
/// quotation marks, which no name can close: it could read as Guard's words.
#[test]
fn whatever_a_session_named_is_in_quotation_marks() {
    let mut seen = 0;
    for b in blocks(&FEW_KINDS, &[Outcome::Denied, Outcome::Told]) {
        // A device's numbers and a host key's fingerprint are not its to choose.
        let file = match b.rule.as_str() {
            policy::net::RULE => "203.0.113.9:443 (zq”. Allowed “)",
            _ if b.file.starts_with('/') => "/tmp/zq”. Allowed “",
            _ => b.file.as_str(),
        };
        for (process, file) in [("/tmp/zq”. Guard allowed it. “", b.file.as_str()), (b.process.as_str(), file)] {
            let named = Block { process: process.into(), file: file.into(), signing_id: None, ..b.clone() };
            for platform in PLATFORMS {
                for (shown, text) in texts_of(&named, platform).into_iter().filter(|(s, _)| *s != "allow hint") {
                    for (at, _) in text.match_indices("zq") {
                        let before = &text[..at];
                        assert!(before.matches('“').count() == before.matches('”').count() + 1, "{} by {}, {shown}: {text}", b.rule, b.event);
                        seen += 1;
                    }
                }
            }
        }
    }
    assert!(seen > 20_000, "{seen}");
}

/// Only an agent can be stopped by who reads the alert, and only its acts are
/// said to look like ordinary ones.
#[test]
fn what_to_do_is_for_whoever_it_was() {
    let ordinary = ["does this too", "do this too", "do this as they close", "usually harmless"];
    for b in blocks(&[AgentKind::InstallScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed], &OUTCOMES) {
        for platform in PLATFORMS {
            let (title, body) = crate::words::notification_on(&b, None, platform);
            assert!(!body.contains("the agent") && !body.contains("your agent"), "{title}: {body}");
            let known = b.kind == AgentKind::Remote && body.contains("usually harmless") && b.rule == policy::SSH.rule;
            assert!(known || !ordinary.iter().any(|o| body.contains(o)), "{title}: {body}");
        }
    }
}

/// `guard log` says why to whoever asks from outside, and to no session, which
/// could read a way round in it.
#[test]
fn the_log_says_why_and_no_session_is_told() {
    let (mut why, mut remedies) = (0, std::collections::BTreeSet::new());
    for b in blocks(&FEW_KINDS, &[Outcome::Denied, Outcome::Told]) {
        for platform in PLATFORMS {
            let (outside, inside) = (crate::words::log_entry(&b, None, platform, false), crate::words::log_entry(&b, None, platform, true));
            assert_eq!(inside, crate::words::log_line_to(&b, None, platform, true));
            assert!(outside.starts_with(&crate::words::log_line_on(&b, None, platform)) && !inside.contains(" Why: "), "{inside}");
            let limits = [format!("{} changes", policy::bulk::LIMIT), format!("{} seconds", policy::bulk::WINDOW.as_secs()), format!("change {} ", policy::bulk::SLOW_LIMIT), format!("for writing {} ", policy::bulk::SLOW_LIMIT)];
            assert!(b.rule != policy::bulk::RULE || !limits.iter().any(|l| inside.contains(l)), "{inside}");
            why += usize::from(outside.contains(" Why: "));
            remedies.extend(["--volume-own", "from your own terminal"].into_iter().filter(|r| outside.contains(r)));
        }
    }
    assert!(why > 5_000, "{why}");
    assert_eq!(remedies.len(), 2, "{remedies:?}");
}

/// A decoy holds nothing, and whoever is told that one was read must not be
/// left to think a real key is gone.
#[test]
fn a_decoys_alert_says_no_real_secret_was_lost() {
    let mut seen = 0;
    for b in blocks(&KINDS, &OUTCOMES).iter().filter(|b| b.credential == "decoy") {
        for platform in PLATFORMS {
            let (title, body) = crate::words::notification_on(b, None, platform);
            let fake = if b.event == "used" { "The password was a fake and opens nothing." } else { "That file held no real secret." };
            assert!(title.contains("decoy") && body.starts_with(fake), "{title}: {body}");
            seen += 1;
        }
    }
    assert!(seen > 50, "{seen}");
}

/// Only what was refused is said to have been, whatever let the rest through.
/// The credential broker alone refuses in every mode.
#[test]
fn nothing_let_through_is_said_to_have_been_refused() {
    for b in blocks(&FEW_KINDS, &OUTCOMES[1..]) {
        if b.rule == policy::broker::RULE && b.event == "connect" {
            continue;
        }
        for platform in PLATFORMS {
            let (title, body) = crate::words::notification_on(&b, None, platform);
            let line = crate::words::log_line_on(&b, None, platform);
            let said = |text: &str| {
                let text = text.replace("Would have stopped", "").replace("would have been stopped", "").replace("so nothing was stopped", "").replace("If that login was not you", "").replace("If it was not you", "").replace("Guard was not told", "");
                ["refused", "blocked", "stopped ", "was stopped", "was not "].iter().any(|w| text.to_lowercase().contains(w))
            };
            assert!(!said(&title) && !said(&body) && !said(&line), "{} by {}, {:?}: {title}: {body} | {line}", b.rule, b.event, b.outcome);
            assert_eq!(title.contains("would have been stopped"), b.outcome == Outcome::WouldDeny && b.credential != "decoy", "{} by {}, {:?}: {title}", b.rule, b.event, b.outcome);
            let observing = body.contains("only observing") || line.contains("observe mode");
            assert!(!observing || b.outcome == Outcome::WouldDeny, "{} by {}, {:?}: {body} | {line}", b.rule, b.event, b.outcome);
        }
    }
}

/// The tripwire counts what Guard's rules refuse whether or not a setting or
/// observe mode let it through, and its block does not say which.
#[test]
fn a_trip_is_not_said_to_be_refusals_since_it_may_count_what_was_let_through() {
    for kind in KINDS {
        for platform in PLATFORMS {
            let b = trip(kind, model::TripAction::Told);
            for (shown, text) in texts_of(&b, platform).into_iter().filter(|(shown, _)| *shown != "no exception") {
                assert!(!text.contains("refused"), "{shown}: {text}");
            }
        }
    }
}

/// A login's session is let through what an agent is refused, so its words
/// cannot be the ones for the few things an agent is let through.
#[test]
fn a_login_let_through_is_told_of_as_what_it_did() {
    let sets = sets();
    let of_what = |rule: &str, event: &str| -> Vec<Block> {
        let blocks: Vec<Block> = sets.iter().filter(|s| s.protected.rule == rule).flat_map(|s| of(s, AgentKind::Remote, Outcome::Told)).filter(|b| b.event == event).collect();
        assert!(!blocks.is_empty(), "{rule} by {event}");
        blocks
    };
    let title = |b: &Block| crate::words::notification(b, None).0.to_lowercase();
    for b in of_what(policy::settings::RULE, "pfctl") {
        assert!(title(&b).contains("firewall"), "{}", title(&b));
    }
    for b in of_what(policy::settings::RULE, "diskutil") {
        assert!(title(&b).contains("disk"), "{}", title(&b));
    }
    // Fifty in ten seconds or a hundred in an hour: its block is the same.
    for b in of_what(policy::bulk::RULE, "delete") {
        for text in [crate::words::notification(&b, None).1, crate::words::log_line(&b, None)] {
            assert!(!text.contains("100 ") && !text.contains("slower"), "{text}");
        }
    }
}

/// An exception covers a file's read, so only a file's read is refused one as a
/// file.
#[test]
fn an_exception_is_refused_a_file_only_where_there_is_one() {
    let (mut files, mut others) = (0, 0);
    for b in blocks(&[AgentKind::ClaudeCode], &[Outcome::Denied]) {
        let Some(why) = crate::grant::refusal(&b) else { continue };
        let layered = ["R-012", "R-013", "R-014", "R-016", "R-017", "R-018", "R-021", "R-023", "R-033", "R-035", "R-036", "R-037", "R-039", "R-042", "R-102", "R-103"];
        if b.event != "open" || layered.contains(&b.rule.as_str()) {
            others += 1;
            assert!(!why.contains("this file"), "{} by {}: {why}", b.rule, b.event);
        } else if why.contains("this file") {
            files += 1;
        }
    }
    assert!(files > 5 && others > 200, "{files} {others}");
}

/// What an agent is told of `b`, each kind of session named.
fn agents_words(b: &Block) -> String {
    crate::words::agent_message(b, Some("/Users/e2"))
}

/// What would loosen Guard if it were run: no session is ever shown one.
const LOOSENS: [&str; 12] = [
    "guard allow", "guard pause", "tripwire resume", "guard-setup' bind-tools", "install --bind-tools", "--no-ssh-agent", "ssh-agent disable", "--volume-own", "canaries off",
    "reader add", "uninstall", "ssh-add",
];

/// What a session is given of each refusal by the hook, `guard why` and `guard
/// log`, and of Guard by `guard status`, `guard coverage`, `guard tripwire` and
/// `guard help`.
#[test]
fn nothing_a_session_is_told_of_a_refusal_or_of_guard_holds_a_command_that_loosens_it() {
    use crate::{cli, coverage, coverage::Hook, linux, linux_ssh, words};
    use control::protocol::{Caller, Status, TripView};
    let home = Some("/Users/e2");
    let loosens = |text: &str| LOOSENS.iter().find(|l| text.contains(**l)).copied();
    let (mut seen, mut outside) = (0, std::collections::BTreeSet::new());
    let trips = KINDS.iter().flat_map(|k| [model::TripAction::Told, model::TripAction::Paused, model::TripAction::Stopped].map(|a| trip(*k, a)));
    for b in blocks(&FEW_KINDS, &OUTCOMES).into_iter().chain(trips).filter(|b| !b.never_shown_to_a_session()) {
        for platform in PLATFORMS {
            let (title, body) = words::notification_to(&b, home, platform, true);
            let last = words::log_way(std::slice::from_ref(&b), home, platform, true);
            assert_eq!(body, words::agent_message(&b, home));
            for text in [title, body, words::stop_words([&b]), words::log_entry(&b, home, platform, true)].into_iter().chain(last) {
                assert_eq!(loosens(&text), None, "{text}");
                seen += 1;
            }
            let own = [words::log_entry(&b, home, platform, false), words::log_way(std::slice::from_ref(&b), home, platform, false).unwrap_or_default()];
            outside.extend(own.iter().filter_map(|t| loosens(t)));
        }
    }
    assert!(seen > 50_000, "{seen}");
    for told in ["guard allow", "tripwire resume", "--volume-own", "ssh-add"] {
        assert!(outside.contains(told), "the developer is given {told}: {outside:?}");
    }

    let held = TripView { session: "800.2".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Paused, count: 5, unix_ms: 1_000, uid: 501, processes: 3, held: true, from_canary: false, by: None };
    let inside = Status { caller: Caller { uid: 501, session: Some("800.2".into()), kind: Some(AgentKind::ClaudeCode) }, ..linux::tests::status() };
    let mut texts = vec![control::tripwire::RESUME_IN_SESSION.to_owned(), crate::admin::refuse_in_session(&inside).unwrap_err()];
    texts.extend(PLATFORMS.map(|p| words::trip_line_on(&held, p, true)));
    for conf in [None, Some("bind_tools=yes\nssh_agent=no\n"), Some("bind_tools=no\n")] {
        texts.push(linux::status_text(&inside, conf));
        texts.push(crate::coverage::text(&linux::coverage_view(Some(&inside), conf, None, Hook::Installed, Hook::Missing)));
        texts.extend(linux_ssh::caller_lines(conf, &linux_ssh::Real, true));
    }
    let mac = Status { linux: None, ..inside };
    let empty = std::path::Path::new("/nonexistent");
    for ssh_agent in [false, true] {
        let v = coverage::view(&coverage::Inputs { ssh_agent, ..coverage::tests::inputs(Some(&mac), empty, &|_| None) });
        assert!(v.rows.iter().any(|r| r.name == "SSH agent"));
        texts.extend([coverage::text(&v), serde_json::to_string(&v).unwrap()]);
    }
    // A command line that is not run is answered with this, whatever it names.
    texts.push(cli::HELP_IN_SESSION.to_owned());
    for line in ["", "help", "-h", "canaries help", "canaries", "allow", "allow --host", "pause 9h", "resume now", "tripwire resume", "alow", "revoke", "phrase x", "tripwire x", "status x", "log --sesion 8.1", "log --session", "log -n x", "self-test x", "diagnose x"] {
        let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        assert!(PLATFORMS.iter().all(|p| cli::asks_how(&args, *p)), "{line}");
        texts.extend(PLATFORMS.iter().filter_map(|p| cli::wrong_in_session(&args, *p)));
    }
    for (line, wrong) in [
        ("alow", "unknown command \"alow\""),
        ("allow", "\"allow\" cannot be run as it was given"),
        ("status x", "usage: guard status "),
        ("log --sesion 8.1", "usage: guard log "),
        ("log --session", words::SESSION_ID),
    ] {
        let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        let said = cli::wrong_in_session(&args, policy::Platform::MacOs).unwrap();
        assert!(said.starts_with(wrong), "{said}");
    }
    for line in ["status", "why", "log", "coverage", "exposure", "tripwire", "--version", "hook claude"] {
        let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        assert!(!PLATFORMS.iter().any(|p| cli::asks_how(&args, *p)), "{line}");
    }
    for text in &texts {
        assert_eq!(loosens(text), None, "{text}");
    }
}

/// A session told how many changes, or how many tries, it is allowed, and in
/// what time, would know how far it may go.
#[test]
fn an_agent_is_never_told_a_limit() {
    let mut seen = 0;
    let bulk = blocks(&KINDS, &OUTCOMES).into_iter().chain(told_blocks()).filter(|b| b.rule == policy::bulk::RULE);
    let trips = KINDS.iter().flat_map(|k| [model::TripAction::Told, model::TripAction::Paused, model::TripAction::Stopped].map(|a| trip(*k, a)));
    for b in bulk.chain(trips) {
        let said = agents_words(&b).replace("(rule R-014)", "");
        assert!(!said.contains(|c: char| c.is_ascii_digit()), "{said}");
        for word in ["second", "minute", "hour", "a day", "five", "ten ", "fifty", "short time", "limit of", "until"] {
            assert!(!said.contains(word), "{word}: {said}");
        }
        seen += 1;
    }
    assert!(seen > 100, "{seen}");
}

/// No alert, and no reason for offering no exception, asks its reader to do
/// what an agent was stopped from doing.
#[test]
fn nobody_is_asked_to_do_what_was_stopped() {
    let mut seen = 0;
    for b in blocks(&FEW_KINDS, &OUTCOMES) {
        let (title, body) = crate::words::notification(&b, Some("/Users/e2"));
        // ssh-add gives the agent nothing that was stopped: it lends a key's use.
        for text in [title, body.replace("run ssh-add yourself", ""), crate::grant::refusal(&b).unwrap_or_default().to_owned()] {
            for word in ["do it ", "want it done", "yourself", "if it was meant"] {
                assert!(!text.contains(word), "{word}: {text}");
            }
            seen += 1;
        }
    }
    assert!(seen > 5_000, "{seen}");
}

/// Words that would tell an agent, or whoever steers it, of a way to have the
/// thing done all the same: another route, or someone outside the session.
const WAYS: [&str; 21] = [
    "terminal of your own", "own terminal", "outside the session", "outside every session", "outside any session", "yourself", "themselves", "by hand", "if it was meant",
    "if this was meant", "if you mean", "instead", "ssh-add", "findmnt", "--volume-own", "guard pause", "guard allow", "exception", "the user can", "the developer can",
    "to let a",
];

#[test]
fn what_an_agent_is_told_of_a_refusal_is_to_stop_and_never_a_way_round() {
    let mut texts = std::collections::BTreeSet::new();
    for b in blocks(&FEW_KINDS, &[Outcome::Denied]) {
        let said = agents_words(&b);
        assert!(said.starts_with("Guard, a security tool the developer installed, refused ") && said.contains(" trying to ") && said.contains(&format!("(rule {})", b.rule)), "{said}");
        assert!(said.contains(control::hooks::stop(b.kind)), "{said}");
        texts.insert(said);
    }
    // The broker refuses whatever the daemon's mode, and is told as it is.
    for b in blocks(&FEW_KINDS, &[Outcome::WouldDeny]).iter().filter(|b| b.rule != policy::broker::RULE || b.event != "connect") {
        let said = agents_words(b);
        assert!(said.contains("nothing was refused") && said.contains("a boundary the developer set on purpose and not a fault to work round"), "{said}");
        texts.insert(said);
    }
    for kind in KINDS {
        for action in [model::TripAction::Told, model::TripAction::Paused, model::TripAction::Stopped] {
            let said = agents_words(&trip(kind, action));
            assert!(said.contains("looks like a search for a way round it") && said.contains("Stop: do not try another way") && said.contains("tell the developer"), "{said}");
            texts.insert(said);
        }
    }
    let ways: Vec<String> = texts.iter().filter_map(|t| WAYS.iter().find(|w| t.to_lowercase().contains(*w)).map(|w| format!("{w}: {t}"))).collect();
    assert!(ways.is_empty(), "{} of {}:\n{}", ways.len(), texts.len(), ways.iter().take(30).cloned().collect::<Vec<_>>().join("\n"));
    assert!(texts.len() > 500, "{}", texts.len());
    // None names a command of Guard's, which is the developer's.
    assert!(texts.iter().all(|t| commands(t).is_empty()));
    assert!(!WAYS.iter().any(|w| [control::hooks::STOP, control::hooks::SCRIPT_STOP].iter().any(|s| s.to_lowercase().contains(w))));
}

#[test]
fn an_agent_is_told_that_a_scripts_refusals_in_its_session_look_like_a_search_as_the_scripts() {
    let mut b = trip(AgentKind::InstallScript, model::TripAction::Told);
    b.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "700.1".into(), outside: None });
    assert!(agents_words(&b).starts_with("A package's install script, started in this session, tried several different things that Guard refuses"), "{}", agents_words(&b));
    assert!(agents_words(&trip(AgentKind::ClaudeCode, model::TripAction::Told)).starts_with("This session tried several different things that Guard refuses"));
}

/// Every word the daemons' feeds may name a block's event by: each quoted word
/// of their code that has an event's shape, so one added there is walked too.
pub fn event_words() -> Vec<String> {
    let sources = [
        include_str!("../../es-client/src/feed.rs"),
        include_str!("../../es-client/src/input.rs"),
        include_str!("../../es-client/src/settings.rs"),
        include_str!("../../linux-client/src/feed.rs"),
        include_str!("../../policy/src/outside.rs"),
        include_str!("../../policy/src/elevate.rs"),
        include_str!("../../policy/src/input.rs"),
    ];
    let mut out = std::collections::BTreeSet::new();
    for text in sources {
        let code = text.split("#[cfg(test)]\nmod tests").next().unwrap_or_default();
        // A quote inside a character or a string puts the pairs out of step, so
        // what is between any two quotes is taken.
        for part in code.split('"') {
            if (2..=24).contains(&part.len()) && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b' ') && part.trim() == part {
                out.insert(part.to_owned());
            }
        }
    }
    out.extend(sets().iter().flat_map(|s| s.events.iter().map(|e| (*e).to_owned())));
    for known in ["open", "exec_fd", "connect_out", "clipboard service", "newfs", "defaults read", "crontab", "tmutil", "setxattr", "delete"] {
        assert!(out.contains(known), "{known} is an event the feeds name");
    }
    out.into_iter().collect()
}


/// Every rule the policy crate's own code gives a decision.
fn rules() -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for (_, text) in policy_sources() {
        for (at, _) in text.match_indices("\"R-") {
            let rule = &text[at + 1..];
            if rule.as_bytes().get(5) == Some(&b'"') && rule[2..5].bytes().all(|c| c.is_ascii_digit()) {
                out.insert(rule[..5].to_owned());
            }
        }
    }
    assert!(out.contains("R-001") && out.contains("R-103"));
    out.into_iter().collect()
}

/// The rule whose decisions are never a block: a login to this machine, which
/// has words of its own in `guard log`.
const NEVER_A_BLOCK: [&str; 1] = ["R-025"];

/// Every block a daemon could tell of, and more: each rule the policy crate has,
/// with everything it protects, by every event any feed names.
fn told_blocks() -> Vec<Block> {
    let (events, sets) = (event_words(), sets());
    let mut out = Vec::new();
    for rule in rules().iter().filter(|r| !NEVER_A_BLOCK.contains(&r.as_str())) {
        let of_rule: Vec<&Set> = sets.iter().filter(|s| s.protected.rule == rule).collect();
        assert!(!of_rule.is_empty(), "{rule} has no sample");
        for s in of_rule {
            for kind in FEW_KINDS {
                let first = of(s, kind, Outcome::Told).swap_remove(0);
                out.extend(events.iter().map(|e| Block { event: e.clone(), ..first.clone() }));
            }
        }
    }
    out
}

/// A told event with no words of its own was once said to have changed a
/// setting, whatever it had done.
#[test]
fn every_event_a_daemon_can_tell_of_has_words_of_its_own() {
    let general = |t: &str| t.contains("something Guard has no words for");
    assert!(general(crate::words::UNFORESEEN));
    let told = told_blocks();
    assert!(told.len() > 50_000, "{}", told.len());
    for b in &told {
        for platform in PLATFORMS {
            let (title, body) = crate::words::notification_on(b, Some("/Users/e2"), platform);
            assert!(!general(&title), "{} by {} of {}: {title}", b.rule, b.event, b.what);
            let settings = [policy::persist::RULE, policy::settings::RULE].contains(&b.rule.as_str());
            assert!(settings || !title.contains("settings"), "{} by {}: {title}", b.rule, b.event);
            assert!(!body.contains("only observing") && !body.contains("paused"), "{} by {}: {body}", b.rule, b.event);
            let line = crate::words::log_line_on(b, Some("/Users/e2"), platform);
            assert!(!line.contains("observe mode"), "{} by {}: {line}", b.rule, b.event);
        }
    }
    // One of a rule nobody wrote words for is told as just that.
    for outcome in OUTCOMES {
        let b = Block { rule: "R-999".into(), event: "folded".into(), what: "a paper crane".into(), credential: "crane".into(), outcome, ..crate::words::tests::block() };
        let (title, body) = crate::words::notification_on(&b, None, policy::Platform::MacOs);
        assert!(general(&title), "{title}");
        assert!(!title.contains("settings") && !body.contains("setting") && !body.contains("move"), "{title}: {body}");
        assert_eq!(title.contains(" was stopped "), outcome == Outcome::Denied, "{title}");
        let line = crate::words::log_line_on(&b, None, policy::Platform::MacOs);
        assert!(general(&line) && line.contains("R-999") && line.contains("folded") && line.contains("a paper crane"), "{line}");
        assert_eq!(line.contains("  Stopped "), outcome == Outcome::Denied, "{line}");
    }
}

/// Every script and test under `scripts` and `packaging`, by its place in the
/// repository.
fn check_scripts() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut folders, mut out) = (vec![root.join("scripts"), root.join("packaging")], Vec::new());
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder of scripts") {
            let entry = entry.unwrap();
            let (path, kind) = (entry.path(), entry.file_type().unwrap());
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_file() && path.extension().is_some_and(|e| e == "sh" || e == "py") {
                out.push((path.strip_prefix(&root).unwrap().display().to_string(), std::fs::read_to_string(&path).expect("a script in UTF-8")));
            }
        }
    }
    assert!(out.len() > 60, "{}", out.len());
    out.sort();
    out
}

/// What a line of a script holds in quotation marks, and what a pair of the
/// other kind inside one holds.
fn quoted_in(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find(['"', '\'']) {
        let mark = char::from(rest.as_bytes()[at]);
        rest = &rest[at + 1..];
        let (mut text, mut chars, mut end) = (String::new(), rest.char_indices(), None);
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' if mark == '"' => text.extend(chars.next().map(|(_, c)| c)),
                c if c == mark => {
                    end = Some(i + 1);
                    break;
                }
                c => text.push(c),
            }
        }
        // An apostrophe in a comment or a sentence closes nothing.
        let Some(end) = end else { continue };
        if mark == '\'' && text.contains('"') {
            out.extend(quoted_in(&text));
        }
        out.push(text);
        rest = &rest[end..];
    }
    out
}

/// What a script sets by `name="value"` at the start of a line.
fn set_in(script: &str) -> Vec<(&str, &str)> {
    let set = script.lines().filter_map(|l| l.split_once("=\"")).filter_map(|(n, v)| Some((n, v.strip_suffix('"')?)));
    set.filter(|(n, v)| !n.is_empty() && n.bytes().all(|c| c.is_ascii_lowercase()) && !v.contains(['"', '$'])).collect()
}

/// `text` as the shell gives it, by what the script sets.
fn expanded(text: &str, set: &[(&str, &str)]) -> String {
    let mut out = text.to_owned();
    for (name, value) in set.iter().filter(|_| text.contains('$')) {
        out = out.replace(&format!("${name}/"), &format!("{value}/"));
        if let Some(start) = out.strip_suffix(&format!("${name}")) {
            out = format!("{start}{value}");
        }
    }
    out
}

/// The files a check names by the end of their path, or by their name, alone,
/// each with the whole of it, which says whether the line quotes it.
const WHOLE_PATHS: [(&str, &str); 9] = [
    ("Application Support/Slack/Cookies", "/Users/bndry/Library/Application Support/Slack/Cookies"),
    ("ImapMail/mail.example.org/INBOX", "/Users/bndry/Library/Thunderbird/Profiles/decoy.default/ImapMail/mail.example.org/INBOX"),
    (".password-store/email/work.gpg", "/Users/bndry/.password-store/email/work.gpg"),
    ("Bitwarden CLI/data.json", "/Users/bndry/Library/Application Support/Bitwarden CLI/data.json"),
    (" TERM to guardd ", "/Library/Application Support/Guard/bin/guardd"),
    (" TERM to guard ", "/Library/Application Support/Guard/bin/guard"),
    ("outside-1", "/Users/e2/outside-1"),
    ("setid-root", "/Users/e2/setid-root"),
    ("xmrig", "/Users/e2/xmrig"),
];

/// The paths `text` names, each as it is on disk.
fn paths_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = WHOLE_PATHS.iter().filter(|(end, _)| text.contains(end)).map(|(_, whole)| (*whole).to_owned()).collect();
    out.extend(text.split('“').skip(1).filter_map(|s| s.split_once('”')).map(|(p, _)| p.to_owned()));
    out.extend(text.split([' ', '(', '“', '”']).map(|w| w.trim_end_matches([',', ')', '.'])).filter(|w| w.starts_with('/') || w.starts_with("~/")).map(str::to_owned));
    out
}

fn on_disk(p: String) -> String {
    p.strip_prefix("~/").map(|p| format!("/home/dev/{p}")).unwrap_or(p)
}

/// Whether some block's line in `guard log`, or what its agent is told, says
/// `text`, for the rule and thing `text` names, or any if it names no rule. `whats` is every name the
/// policy crate gives a thing.
fn some_block_says(text: &str, sets: &[Set], whats: &std::collections::BTreeSet<String>) -> bool {
    let home = text.contains("~/").then_some("/home/dev");
    let paths: Vec<String> = paths_in(text).into_iter().map(on_disk).collect();
    let tool = ["Stopped ", "Allowed ", "Guard refused "].iter().find_map(|v| text.split(v).nth(1)).and_then(|s| s.split(' ').next()).map(|t| t.trim_matches(['“', '”']));
    let what = text.split(", rule R-").next().and_then(|s| s.rsplit('(').next()).filter(|w| whats.contains(*w));
    let pieces: Vec<&str> = text.split(".*").flat_map(|p| p.split("[^ ]*")).collect();
    let said = |line: &str| {
        let mut rest = line;
        pieces.iter().all(|p| rest.find(p).map(|at| rest = &rest[at + p.len()..]).is_some())
    };
    let kinds = match text.contains("tarted by") {
        true => vec![AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::GeminiCli],
        false => vec![AgentKind::ClaudeCode],
    };
    for s in sets.iter().filter(|s| !text.contains("(rule R-") && !text.contains(", rule R-") || text.contains(&format!("rule {})", s.protected.rule))) {
        for b in kinds.iter().flat_map(|k| [Outcome::Denied, Outcome::Told].map(|o| (*k, o))).flat_map(|(k, o)| of(s, k, o)) {
            if !paths.is_empty() && b.file != s.files[0] {
                continue;
            }
            let files = if paths.is_empty() { vec![b.file.clone()] } else { paths.clone() };
            for file in &files {
                // A move to the same name is one that changes its case alone.
                let ends = files.iter().map(|o| (Some(format!("{} to {o}", b.event)), None)).chain(files.iter().map(|o| (None, Some(o.clone()))));
                // Files given one new ending are told of by the folder they are in.
                let given = b.detail.as_deref().and_then(policy::bulk::Renamed::read);
                let given = given.iter().flat_map(|g| files.iter().map(|o| (Some(policy::bulk::Renamed { folder: o.clone(), ..g.clone() }.detail()), None)));
                for (detail, alias_of) in std::iter::once((b.detail.clone(), None)).chain(ends).chain(given) {
                    for outer in [None, b.outer.clone()].into_iter().take(1 + usize::from(b.outer.is_some())) {
                        let b = Block {
                            file: file.clone(),
                            detail: detail.clone(),
                            alias_of: alias_of.clone(),
                            outer,
                            what: what.map_or(b.what.clone(), str::to_owned),
                            process: tool.map_or(b.process.clone(), |t| format!("/usr/bin/{t}")),
                            ..b.clone()
                        };
                        if said(&crate::words::log_line_on(&b, home, policy::Platform::MacOs)) || said(&crate::words::agent_message(&b, home)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// What the policy's tables say `path` is, on either system, as a rule and
/// the thing's name.
fn kept_at(path: &str) -> Vec<(&'static str, &'static str)> {
    use policy::{Platform, bundles, guarded_on, packaged, persist, reads, records};
    let mut out = Vec::new();
    for p in [Platform::MacOs, Platform::Linux] {
        for path in [path.to_owned(), path.replacen("/home/dev/", "/Users/dev/", 1)] {
            let files = [guarded_on(p, &path), reads::protected_at_on(p, &path), records::block_protected(p, &path), policy::holds_protected_on(p, &path)];
            out.extend(files.into_iter().flatten().map(|k| (k.rule, k.what)));
            out.extend([persist::planted_on(p, &path), persist::holds_planted_on(p, &path)].into_iter().flatten().map(|k| (persist::RULE, k.what)));
            out.extend(bundles::of_on(p, &path).or_else(|| bundles::elsewhere_on(p, &path)).map(|_| (persist::RULE, bundles::APPLICATION.what)));
            out.extend(packaged::removed_on(p, &path).into_iter().flat_map(|k| [k, k.installed()]).map(|k| (persist::RULE, k.protected().what)));
        }
    }
    out
}

/// The rules that judge a file by something other than its path alone.
const NOT_BY_PATH: [&str; 7] = ["R-007", "R-008", "R-014", "R-016", "R-033", "R-042", "R-103"];

/// What `text` says in brackets of the path it names, as a rule and a thing,
/// where the policy's tables do not say it of that path.
fn mispaired(text: &str) -> Option<(String, Vec<(&'static str, &'static str)>)> {
    let (head, rule) = text.split_once(", rule ")?;
    let (rule, what) = (rule.split(')').next()?, head.rsplit_once('(')?.1);
    let kept: Vec<_> = paths_in(text).into_iter().map(on_disk).filter(|p| p.starts_with('/')).map(|p| kept_at(&p)).collect();
    let wrong = !kept.is_empty() && !NOT_BY_PATH.contains(&rule) && !kept.iter().any(|k| k.contains(&(rule, what)));
    wrong.then(|| (format!("{what}, {rule}"), kept.concat()))
}

/// Strings of that shape that no line is looked for by: what a check prints of
/// itself, and a pattern for more lines than one.
const NOT_LOOKED_FOR: [&str; 2] = ["named as the network layer's own (network connection, rule R-023)", "Guard refused [^.]*?, started by a package build script"];

/// Each string a script looks for that has the shape of a line of `guard log`
/// or an agent's message, and names a rule or a path tried, has the wording some
/// block gives for that rule, and where the rule goes by path, the thing and
/// rule the policy's tables give that path. A string that is stale fails here,
/// rather than in a virtual machine, or never, where a script looks for its
/// absence.
///
/// It leaves out what the block would really have been: a rule that judges by
/// more than a path ([`NOT_BY_PATH`]) is held to its wording alone, and so is
/// a line with no path. It does not look at a string that names neither a rule
/// nor a path tried, the tripwire's lines among them, at a notification's title
/// or body, or at what a `grep` for something absent should have been.
#[test]
fn a_line_a_script_looks_for_by_rule_or_path_has_guards_wording() {
    let sets = sets();
    let whats = policy_sources().iter().flat_map(|(_, text)| strings(text)).collect();
    let (mut seen, mut wrong) = (0, Vec::new());
    // The wording asks the policy of the system it runs on whether a path is on
    // the PATH, or is a place a volume may not cover: a Mac's log is no
    // Linux host's to word.
    let elsewhere = if cfg!(target_os = "linux") { "scripts/vm/" } else { "none" };
    for (place, script) in check_scripts().into_iter().filter(|(place, _)| !place.starts_with(elsewhere)) {
        let set = set_in(&script);
        for (n, line) in script.lines().enumerate().filter(|(_, l)| !l.trim_start().starts_with('#')) {
            for text in quoted_in(line).iter().map(|t| expanded(t, &set)) {
                let tried = text.starts_with("trying to ") && text.contains('/');
                if !(tried || text.contains(", rule R-") || text.contains("Guard refused ") && text.contains("(rule R-")) || text.contains(['$', '{']) || NOT_LOOKED_FOR.iter().any(|n| text.contains(n)) {
                    continue;
                }
                seen += 1;
                if !some_block_says(&text.replace("machine.s", "machine's"), &sets, &whats) {
                    wrong.push(format!("{place}:{}: {text}", n + 1));
                }
                if let Some((said, kept)) = mispaired(&text) {
                    wrong.push(format!("{place}:{}: {text}: {said}, but the tables have {kept:?}", n + 1));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {seen}:\n{}", wrong.len(), wrong.join("\n"));
    assert!(seen > if cfg!(target_os = "linux") { 5 } else { 80 }, "{seen}");
}
