//! The boundary, as pure decisions. A process in an agent session or a
//! script's tree may not open, link, move or connect to a protected
//! credential: SSH keys and agents, AWS files, the npm, GitHub and registry
//! tokens, the git credential store, `~/.netrc`, browser stores, the
//! agents' own login tokens, wallets' and password managers' stores, and
//! the Keychain's files. Each credential's own consumer, named by code
//! identity and never by path alone, may still open its own credential while
//! its signature is valid and it is not being debugged; on Linux, where
//! programs carry no signature, a consumer is named by its file, root's
//! alone, and that file's digest ([`Identity::File`]). A file-based keychain
//! is read by Keychain clients, judged by the kind of code they are. A
//! script may not start a
//! coding agent (R-012); persistence (`persist`), bulk changes (`bulk`) and
//! running code outside the session (`outside`) have modules of their own.
//! Every rule has an identifier that logs and denials cite.

use browsers::{MACOS_CHROMIUM, MACOS_GECKO};
use model::{AgentKind, AgentTag, EventKind, StartsAgent, Verdict};

pub mod addressed;
pub mod agent;
pub mod broker;
mod browsers;
pub use browsers::is_linux_browser;
pub mod bulk;
pub mod bundles;
pub mod canary;
pub mod commands;
pub mod copies;
pub mod devices;
pub mod elevate;
pub mod disguise;
pub mod environ;
pub mod evade;
pub mod footholds;
pub mod grant;
pub mod guardfs;
pub mod held;
pub mod hosts;
pub mod identity;
pub mod input;
pub mod listen;
pub mod lookalike;
pub mod apps;
pub mod logins;
pub mod modules;
pub mod mount;
pub mod net;
pub mod often;
pub mod observed;
pub mod outside;
pub mod packaged;
pub mod persist;
pub mod privacy;
pub mod privilege;
pub mod reach;
pub mod records;
pub mod remote;
pub mod script;
pub mod settings;
pub mod system;
pub mod tamper;
pub mod traces;
pub mod tools;
pub mod tripwire;
pub mod volume;
pub mod win;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub would: Verdict,
    pub rule: Option<&'static str>,
    pub reason: &'static str,
}

impl Decision {
    pub const ALLOW: Decision = Decision {
        would: Verdict::Allow,
        rule: None,
        reason: "no rule applies",
    };
}

pub fn decide(event: EventKind, agent: Option<&AgentTag>) -> Decision {
    match (event, agent) {
        (EventKind::AuthExec | EventKind::NotifyExec, Some(_)) => Decision {
            would: Verdict::Log,
            rule: None,
            reason: "exec inside an agent session",
        },
        _ => Decision::ALLOW,
    }
}

/// A coding agent started from a script's session (R-012). Tier 0: no
/// exception or pause ever lets a script start an agent.
pub const START_AGENT: Protected = Protected {
    rule: "R-012",
    what: "a coding agent",
    credential: Credential::Agent,
    tier: Tier::Zero,
};

/// The exec decision. `agent` is the new image's session, which an exec
/// inherits; `starts_agent` says the new image is one the configuration's
/// agent roots name. A session whose profile says it may not start a coding
/// agent, an install or build script's, is refused one, which would run with
/// the developer's own agent login on the script's behalf; an agent starting
/// another agent is allowed. A CI step's session may start one only where
/// its workflow allows it ([`decide_exec_allowed`]); here nothing does.
pub fn decide_exec(agent: Option<&AgentTag>, starts_agent: bool) -> Decision {
    decide_exec_allowed(agent, starts_agent, false)
}

/// The exec decision for a session whose workflow allows agents or not, as
/// the CI step's session was told when it was opened.
/// The refusal of a CI step says how to allow it.
pub fn decide_exec_allowed(agent: Option<&AgentTag>, starts_agent: bool, agents_allowed: bool) -> Decision {
    match agent {
        Some(t) if starts_agent && !t.profile().may_start_agent.lets(agents_allowed) => Decision {
            would: Verdict::Deny,
            rule: Some(START_AGENT.rule),
            reason: if t.profile().may_start_agent == StartsAgent::IfAllowed {
                "a coding agent started from a CI step whose workflow does not allow agents; allow-agents: true on Guard's action, or guard-shell --allow-agents, allows them"
            } else {
                "a coding agent started from a script's session"
            },
        },
        _ => decide(EventKind::AuthExec, agent),
    }
}

/// Which credential a protected file holds. A consumer is bound to one.
/// `Folder` is a folder that holds protected files further down, such as a
/// home folder; no consumer is ever bound to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Credential {
    Aws,
    SshKey,
    Npmrc,
    GhHosts,
    GitCredentials,
    Browser,
    Folder,
    /// Guard's own files and processes (`tamper`). No consumer.
    Guard,
    /// `~/.netrc`: logins for machines, read by curl and git over HTTPS.
    Netrc,
    /// A package registry's publishing token: crates.io's, PyPI's or
    /// RubyGems'. No consumer by default: publishing is the developer's
    /// to do from their own terminal, and a build script or install
    /// script holding one is how a worm spreads.
    RegistryToken,
    /// Codex CLI's login, `~/.codex/auth.json`, read only by Codex itself
    /// ([`owns`]), which also owns its own settings (`persist`).
    CodexLogin,
    /// Claude Code's login, `~/.claude/.credentials.json`, read only by
    /// Claude Code itself, which also owns its own settings.
    ClaudeLogin,
    /// Gemini CLI's login and its MCP and agent-to-agent tokens under
    /// `~/.gemini`, read only by Gemini CLI's own process: a script, which
    /// no code identity names, so lineage knows it ([`agent_owns`]).
    GeminiLogin,
    /// The GitHub Copilot editor plugins' tokens, under
    /// `~/.config/github-copilot`. No consumer: no agent reads them.
    CopilotLogin,
    /// Copilot CLI's login state, provider keys and MCP tokens under
    /// `~/.copilot`, read only by Copilot CLI's own binary, by its
    /// signature.
    CopilotCliLogin,
    /// OpenCode's API keys and tokens under `~/.local/share/opencode`, read
    /// only by OpenCode itself, by its signature.
    OpenCodeLogin,
    /// Aider's key from its sign-in, `~/.aider/oauth-keys.env`, read only
    /// by Aider's own process, a script, as for Gemini CLI.
    AiderLogin,
    /// Kiro CLI's login, and Amazon Q Developer CLI's, which it came from,
    /// with Amazon Q's settings under `~/.aws/amazonq`: read only by the
    /// agent's own process, as for Gemini CLI.
    KiroLogin,
    /// Cline's provider keys and tokens under `~/.cline/data`, read only by
    /// Cline's own process.
    ClineLogin,
    /// OpenClaw's sign-ins, channel credentials and identity keys under
    /// `~/.openclaw`, read only by OpenClaw's own process.
    OpenClawLogin,
    /// Kubernetes cluster credentials, `~/.kube/config` and the other files
    /// beside it, read by kubectl.
    KubeConfig,
    /// Container registry logins, `~/.docker/config.json`, read by the
    /// Docker CLI.
    DockerConfig,
    /// Terraform's tokens for its registries and HCP Terraform,
    /// `~/.terraform.d/credentials.tfrc.json`.
    TerraformToken,
    /// The Google Cloud CLI's credentials and tokens. No consumer: the CLI
    /// is a script that Python runs.
    GcloudLogin,
    /// The Azure CLI's token caches. No consumer, as for Google Cloud.
    AzureLogin,
    /// A cryptocurrency wallet: a desktop wallet's data, or a wallet
    /// extension's storage in a browser (R-019). No consumer.
    Wallet,
    /// A password manager's local store (R-019). No consumer.
    PasswordStore,
    /// The data-protection keychain's files (R-020). No consumer.
    Keychain,
    /// A file-based keychain, such as the login keychain (R-020), read
    /// only by Keychain clients ([`keychain_client`]).
    LoginKeychain,
    /// A Linux desktop's keyring, GNOME Keyring's or KWallet's (R-020). No
    /// consumer: its daemon starts at login, outside every session.
    DesktopKeyring,
    /// A coding agent a script tried to start (R-012). No consumer.
    Agent,
    /// A startup item, shell profile, or agent or editor settings file
    /// (`persist`). No consumer.
    Persistence,
    /// The developer's files outside a session's project (`bulk`). No
    /// consumer.
    Files,
    /// A terminal multiplexer's server the session did not start
    /// (`outside`). No consumer.
    Terminal,
    /// launchd's jobs (`outside`). No consumer.
    Launchd,
    /// Another application asked to act (`outside`). No consumer.
    OtherApp,
    /// The login password, checked or asked for from a session (`prompt`).
    /// No consumer.
    LoginPassword,
    /// What an install or build script may not read: `.env` files, shell
    /// history, and MCP and agent configuration (`reads`). No consumer.
    ScriptSecrets,
    /// A folder or file the configuration closes to sessions ([`CLOSED`],
    /// R-026): on Linux, a CI runner's temporary folder and the folder of
    /// the job's command files. No consumer.
    Closed,
    /// A decoy credential Guard planted, which nothing legitimate reads
    /// (`canary`, R-030). No consumer.
    Decoy,
    /// A session's connection or send to a destination outside its lists,
    /// or to a listener of this machine outside its session (`net`,
    /// R-023). No consumer.
    Network,
    /// A file an environment variable in a CI step's own session located
    /// as a credential (R-032): on a developer's machine the file such a
    /// variable names is kept for its consumer, since on Linux
    /// `guard-launch`'s patterns keep what only locates a credential
    /// (`crates/launcher/src/lib.rs`), but in a job the file it names is
    /// the secret itself. No table names the place, since it differs with
    /// the session; no consumer.
    CiLocated,
    /// A credential asked of Guard's credential broker (`broker`, R-031),
    /// which `guard-broker` refused. No consumer.
    Broker,
    /// Credentials Guard's broker handed back to the developer, kept in
    /// their home until they move them ([`BROKER_HAND_BACK`]). No consumer.
    BrokerHandBack,
    /// Another process's memory or control, taken from a session
    /// (`reach`, R-033). No consumer.
    OtherProcess,
    /// The screen or the clipboard, watched by `screencapture` or `pbpaste`
    /// (`input`, R-035). No consumer.
    Input,
    /// The machine's settings, changed by the firewall's, the packet
    /// filter's, the system policy's and the disks' own tools and by `log`
    /// (`settings`, R-037). No consumer.
    Settings,
    /// A removable or shared volume a session wrote to or read from outside
    /// its project (`volume`, R-036). No consumer.
    Volume,
    /// Root's identity, taken by a session (`elevate`, R-042). No consumer.
    Root,
    /// The privacy database, which says what each program may reach
    /// (`privacy`, R-043). No consumer.
    Privacy,
    /// A file named like one of Guard's commands, put in a folder on the
    /// PATH from a session (`lookalike`, R-038). No consumer.
    Lookalike,
    /// The login of a cloud or command-line tool in a Linux home, such as
    /// `doctl`'s or Pulumi's (R-015). No consumer: the tool is run from the
    /// developer's own terminal.
    ToolLogin,
    /// A person's mail store in a home, the settings of a mail tool that
    /// hold a password, or on macOS the text messages (`records`, R-100). No
    /// consumer.
    MailStore,
    /// A file that holds the machine's own secrets (`system`, R-101): host
    /// keys, keytabs, the stores of sssd and samba, a node's keys, mail
    /// spools, and the password files, which are told. No consumer.
    SystemSecret,
    /// A program a session ran that is told by its name (`tools`, R-103). No
    /// consumer.
    Program,
    /// A device node a session opened, judged by its type and numbers
    /// (`devices`, R-102). No consumer.
    Device,
}

impl Credential {
    /// The credential's name as a block gives it (`Block::credential` in
    /// `crates/control/src/protocol.rs`), which `guard`'s words read.
    pub fn name(self) -> &'static str {
        match self {
            Credential::Aws => "aws",
            Credential::SshKey => "ssh_key",
            Credential::Npmrc => "npmrc",
            Credential::GhHosts => "gh_hosts",
            Credential::GitCredentials => "git_credentials",
            Credential::Browser => "browser",
            Credential::Folder => "folder",
            Credential::Guard => "guard",
            Credential::Netrc => "netrc",
            Credential::RegistryToken => "registry_token",
            Credential::CodexLogin => "codex_login",
            Credential::ClaudeLogin => "claude_login",
            Credential::GeminiLogin => "gemini_login",
            Credential::CopilotLogin => "copilot_login",
            Credential::CopilotCliLogin => "copilot_cli_login",
            Credential::OpenCodeLogin => "opencode_login",
            Credential::AiderLogin => "aider_login",
            Credential::KiroLogin => "kiro_login",
            Credential::ClineLogin => "cline_login",
            Credential::OpenClawLogin => "openclaw_login",
            Credential::KubeConfig => "kube_config",
            Credential::DockerConfig => "docker_config",
            Credential::TerraformToken => "terraform_token",
            Credential::GcloudLogin => "gcloud_login",
            Credential::AzureLogin => "azure_login",
            Credential::Wallet => "wallet",
            Credential::PasswordStore => "password_store",
            Credential::Keychain => "keychain",
            Credential::LoginKeychain => "login_keychain",
            Credential::DesktopKeyring => "desktop_keyring",
            Credential::Agent => "agent",
            Credential::Persistence => "persistence",
            Credential::Files => "files",
            Credential::Terminal => "terminal",
            Credential::Launchd => "launchd",
            Credential::OtherApp => "other_app",
            Credential::LoginPassword => "login_password",
            Credential::ScriptSecrets => "script_secrets",
            Credential::Closed => "closed",
            Credential::Decoy => "decoy",
            Credential::Network => "network",
            Credential::CiLocated => "ci_located",
            Credential::Broker => "broker",
            Credential::BrokerHandBack => "broker_hand_back",
            Credential::OtherProcess => "other_process",
            Credential::Input => "input",
            Credential::Settings => "settings",
            Credential::Volume => "volume",
            Credential::Root => "root",
            Credential::Privacy => "privacy",
            Credential::Lookalike => "lookalike",
            Credential::ToolLogin => "tool_login",
            Credential::MailStore => "mail_store",
            Credential::SystemSecret => "system_secret",
            Credential::Program => "program",
            Credential::Device => "device",
        }
    }
}

// The rules on the login password (R-021) and on what install scripts read
// (R-022), whose credentials come just before the closed paths' at the end
// of the list above.
pub mod prompt;
pub mod reads;

/// How sensitive a protected credential is, which decides whether the
/// developer may ever uncover it from an agent session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// Crown jewels. Never readable from an agent session: no exception and
    /// no pause ever uncovers one.
    Zero,
    /// High-value access. Denied to agent sessions, but the developer may
    /// grant a scoped, time-limited exception, and a pause observes rather
    /// than denies an agent session's reads.
    One,
}

/// A protected credential file: the rule that protects it, what it is, the
/// credential it holds, and how sensitive it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protected {
    pub rule: &'static str,
    pub what: &'static str,
    pub credential: Credential,
    pub tier: Tier,
}

// Every credential file but an SSH private key is Tier 1, so each may carry
// an exception. Guard cannot tell a production AWS profile from another by
// its path. The npm token in `~/.npmrc` is a publishing token, which could
// argue for Tier 0; it is Tier 1 like the other files, an open choice. An
// SSH private key is Tier 0: no program opens one from a session, `ssh`
// included ([`consumer_opens`]), and no exception or pause uncovers one,
// since sessions use keys through the developer's SSH agent alone.
pub const AWS: Protected = Protected {
    rule: "R-001",
    what: "AWS credentials",
    credential: Credential::Aws,
    tier: Tier::One,
};
pub const SSH: Protected = Protected {
    rule: "R-002",
    what: "SSH private key",
    credential: Credential::SshKey,
    tier: Tier::Zero,
};
pub const NPMRC: Protected = Protected {
    rule: "R-003",
    what: "npm token file",
    credential: Credential::Npmrc,
    tier: Tier::One,
};
pub const GH_HOSTS: Protected = Protected {
    rule: "R-004",
    what: "GitHub CLI token file",
    credential: Credential::GhHosts,
    tier: Tier::One,
};
pub const GIT_CREDENTIALS: Protected = Protected {
    rule: "R-004",
    what: "git credential store",
    credential: Credential::GitCredentials,
    tier: Tier::One,
};
pub const BROWSER: Protected = Protected {
    rule: "R-005",
    what: "browser cookie or password store",
    credential: Credential::Browser,
    tier: Tier::One,
};
/// A folder above protected files, such as a home folder or `~/.config`.
/// Renaming one from an agent session would move protected files with it. A
/// folder move is denied outright, and no exception is ever keyed to a folder,
/// so it carries Tier 0 to make an exception on it structurally impossible.
pub const FOLDER: Protected = Protected {
    rule: "R-006",
    what: "folder holding protected files",
    credential: Credential::Folder,
    tier: Tier::Zero,
};
/// `~/.netrc`: logins by host, which curl and git over HTTPS read.
pub const NETRC: Protected = Protected {
    rule: "R-009",
    what: "machine logins (.netrc)",
    credential: Credential::Netrc,
    tier: Tier::One,
};
/// A package registry's publishing token: `~/.cargo/credentials.toml` (and
/// its older name, `credentials`), `~/.pypirc` and `~/.gem/credentials`.
/// npm's equivalent is R-003's.
pub const REGISTRY: Protected = Protected {
    rule: "R-010",
    what: "package registry token",
    credential: Credential::RegistryToken,
    tier: Tier::One,
};
/// Cloud, cluster and container credentials (R-015). kubectl, the Docker
/// CLI and Terraform may be bound to their own; the Google Cloud and Azure
/// CLIs are scripts run by Python, so nothing in a session reads theirs.
pub const KUBE: Protected = Protected {
    rule: "R-015",
    what: "Kubernetes cluster credentials",
    credential: Credential::KubeConfig,
    tier: Tier::One,
};
pub const DOCKER: Protected = Protected {
    rule: "R-015",
    what: "container registry logins",
    credential: Credential::DockerConfig,
    tier: Tier::One,
};
pub const TERRAFORM: Protected = Protected {
    rule: "R-015",
    what: "Terraform token",
    credential: Credential::TerraformToken,
    tier: Tier::One,
};
pub const GCLOUD: Protected = Protected {
    rule: "R-015",
    what: "Google Cloud credentials",
    credential: Credential::GcloudLogin,
    tier: Tier::One,
};
pub const AZURE: Protected = Protected {
    rule: "R-015",
    what: "Azure tokens",
    credential: Credential::AzureLogin,
    tier: Tier::One,
};
/// The login of a cloud or command-line tool that has no consumer of its
/// own, in a Linux home ([`logins`]): DigitalOcean's, Hetzner's, Pulumi's,
/// Netlify's, Stripe's, GitLab's, GitHub's older `hub` and IBM Cloud's.
pub const TOOL_LOGIN: Protected = Protected {
    rule: "R-015",
    what: "a cloud or tool login",
    credential: Credential::ToolLogin,
    tier: Tier::One,
};

/// What `guard broker remove` and uninstall hand back, under the broker's
/// own rule: every file directly in a fresh
/// `~/guard-broker-credentials-TIME-PID-RANDOM` folder
/// ([`broker_hand_back_folder`]), what Guard wrote there and anything the
/// developer's own tools write beside it, where it lies in plain text until
/// the developer moves it. Tier 0: the broker exists to keep these from
/// sessions, so no exception or pause uncovers one. No consumer. macOS's
/// alone, where the broker is, and in a home in `/Users`, where it hands
/// back, not root's.
pub const BROKER_HAND_BACK: Protected = Protected {
    rule: broker::RULE,
    what: "credentials Guard's broker handed back",
    credential: Credential::BrokerHandBack,
    tier: Tier::Zero,
};

/// Whether `name`, a component in lower case, is a hand-back folder's as
/// `guard broker` makes it: `guard-broker-credentials-`, then the Unix time
/// and the process ID that wrote it, as Rust writes a `u64` and a `u32`,
/// and 16 random bytes as 32 lower-case hex digits, joined by `-`; or as
/// earlier builds made it, with no random part, so that what they handed
/// back stays protected. Nothing broader.
fn broker_hand_back_folder(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("guard-broker-credentials-") else {
        return false;
    };
    let (time, pid, random) = match rest.split('-').collect::<Vec<_>>()[..] {
        [time, pid, random] => (time, pid, Some(random)),
        [time, pid] => (time, pid, None),
        _ => return false,
    };
    time.parse::<u64>().is_ok_and(|t| t.to_string() == time)
        && pid.parse::<u32>().is_ok_and(|p| p.to_string() == pid)
        && random.is_none_or(|r| r.len() == 32 && r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// A folder or file the configuration closes to sessions (R-026): on
/// Linux, a CI runner's temporary folder and the folder of the job's
/// command files, as `guardd-linux --closed` names them. The temporary
/// folder holds checkout's credential and other steps' scripts; the
/// command files set later steps' environment and `PATH`.
/// No table names these places, only the configuration, so no `protected`
/// function returns this. No consumer is bound to it, and what an open is
/// for does not matter, since fanotify cannot tell a read from a write:
/// every open from a session is refused. Tier 0: no exception or pause ever
/// uncovers one. R-023 and R-024 are taken by the network layer and the exposed
/// listeners, and R-025 by remote logins.
pub const CLOSED: Protected = Protected {
    rule: "R-026",
    what: "a folder closed to sessions",
    credential: Credential::Closed,
    tier: Tier::Zero,
};

/// A file an environment variable in a CI step's own session located as a
/// credential, such as `AWS_SHARED_CREDENTIALS_FILE` or
/// `GOOGLE_APPLICATION_CREDENTIALS` (`guard-session`'s `located`): refused
/// to every session, by the exact path a session named it with when it
/// opened or by the device and inode it led to then, for as long as
/// `guardd-linux` remembers it (`control::Sessions::ever_located`), which
/// outlives the session that located it, so a rename or a fresh file made
/// at the same place is still refused to a later step in the same job.
/// No table names the place, since it differs with the job, so only
/// `protected` returns this, from what a session's own opening told
/// `guardd-linux`; no consumer. Tier 0, as `CLOSED` is, for the same
/// reason: no exception or pause is keyed to a place that is not fixed.
pub const CI_LOCATED: Protected = Protected {
    rule: "R-032",
    what: "a credential file the job's own environment located",
    credential: Credential::CiLocated,
    tier: Tier::Zero,
};

/// Cryptocurrency wallets and password managers' stores (R-019). Tier 0: a
/// wallet's seed or a password vault opens everything else, and once read
/// cannot be revoked as a token can, so no exception or pause ever uncovers
/// one; nor has any agent session a reason to read one. No consumer: the
/// wallets and password managers are not started from agent sessions. Each
/// product's own app could later be bound by its signature.
pub const WALLET: Protected = Protected {
    rule: "R-019",
    what: "cryptocurrency wallet",
    credential: Credential::Wallet,
    tier: Tier::Zero,
};
/// Firefox's extensions' storage, which cannot be told apart by extension
/// ([`FIREFOX_EXTENSION_PREFIX`]), so may hold a wallet's.
pub const EXTENSION_STORE: Protected = Protected {
    rule: "R-019",
    what: "browser extension storage",
    credential: Credential::Wallet,
    tier: Tier::Zero,
};
pub const PASSWORD_STORE: Protected = Protected {
    rule: "R-019",
    what: "password manager store",
    credential: Credential::PasswordStore,
    tier: Tier::Zero,
};

/// The Keychain's files under `~/Library/Keychains` (R-020), a rule of their
/// own rather than part of R-019's: their readers differ, since Keychain
/// clients read the file-based login keychain themselves, in their own
/// processes ([`keychain_client`]), and the technique differs (ATT&CK
/// T1555.001). Tier 0: a keychain holds every password it keeps, and a
/// pause, or an exception for a session, which covers every program in it,
/// would hand the file to a copier.
///
/// The data-protection keychain, in the folder named by a UUID, has no
/// reader in any session: no process opened it while `security` and git's
/// credential helper ran (measured on macOS 26).
pub const KEYCHAIN_DB: Protected = Protected {
    rule: "R-020",
    what: "data-protection keychain",
    credential: Credential::Keychain,
    tier: Tier::Zero,
};
/// A file-based keychain: every file directly in `~/Library/Keychains`, such
/// as `login.keychain-db`, the older `login.keychain`, the safe-save copy
/// written beside a keychain as it changes, and any other `*.keychain` or
/// `*.keychain-db`.
pub const LOGIN_KEYCHAIN: Protected = Protected {
    rule: "R-020",
    what: "keychain file",
    credential: Credential::LoginKeychain,
    tier: Tier::Zero,
};
/// A Linux desktop's keyring, which holds every secret the desktop's
/// programs keep through the Secret Service, as the Keychain's files do on
/// macOS. Tier 0, for the same reason.
pub const DESKTOP_KEYRING: Protected = Protected {
    rule: "R-020",
    what: "desktop keyring",
    credential: Credential::DesktopKeyring,
    tier: Tier::Zero,
};

/// Apple's own Keychain clients, by signing identifier on a platform
/// binary, as `codesign -dv` reports them on macOS 26: `security` and git's
/// credential helper, both seen opening the login keychain in their own
/// processes, and `ssh-add` and `ssh`, which keep and read key passphrases
/// there with `UseKeychain` (whether `ssh` opens the file itself is
/// unverified). Any other Apple program is refused, since many print or copy
/// whatever file they are given (`compression_tool`, `xmllint`).
const APPLE_KEYCHAIN_CLIENTS: [&str; 4] =
    ["com.apple.security", "com.apple.git-credential-osxkeychain", "com.apple.ssh-add", "com.apple.ssh"];

/// Signed tools that carry files elsewhere, by team and signing identifier:
/// gh, the AWS CLI and Terraform as the installer binds them, and the
/// Docker CLI and the kubectl Docker Desktop bundles, as `codesign -dv`
/// reports them. Docker's own Keychain helper, signed by the same team, is
/// not one of them. Other builds are known by name (`grant::UPLOADERS`).
const SIGNED_UPLOADERS: [(&str, &str); 5] = [
    ("VEKTX9H2N7", "gh"),
    ("94KV3E626L", "7d7ae5-aws"),
    ("D38WU7D763", "terraform"),
    ("9BNSXJN65R", "docker"),
    ("9BNSXJN65R", "kubectl"),
];

/// Whether `code` may read a file-based keychain from a session as a
/// Keychain client (R-020), whose signature can be trusted now and which
/// was not started with a `DYLD_` variable: one of Apple's own Keychain
/// clients ([`APPLE_KEYCHAIN_CLIENTS`]), or a program signed by a
/// third-party team. Of the latter, not an interpreter, a general tool that
/// prints or copies what it reads, or a tool that carries files elsewhere
/// (`grant::INTERPRETERS`, `grant::GENERAL_TOOLS`, `grant::UPLOADERS`, by
/// its signing identifier, which a renamed copy keeps, and
/// [`SIGNED_UPLOADERS`]), nor a coding agent, which reads whatever file it
/// is asked to. Never a third-party credential’s bound consumer
/// (`consumers`), which acts on files it is given, an ad hoc build or
/// unsigned code. Apple’s own clients are judged by the allowlist alone, so
/// `ssh`, which is also the SSH keys’ bound consumer, keeps reading its
/// passphrases.
///
/// So `security`, `git-credential-osxkeychain`, `ssh` and signed apps that
/// use the Keychain API, which open the file in their own processes, keep
/// working, while the copiers, uploaders and scripts a stealer would use are
/// refused. A signed native program the lists do not name can still read
/// the file: this rule narrows the attack rather than closing it.
pub fn keychain_client(code: &Code<'_>, consumers: &[Consumer]) -> bool {
    let Some(id) = code.signing_id else {
        return false;
    };
    if !code.trustworthy() || !code.may_stand() {
        return false;
    }
    if code.platform {
        return APPLE_KEYCHAIN_CLIENTS.contains(&id);
    }
    if consumers.iter().any(|c| c.identity.matches(code)) {
        return false;
    }
    let names = grant::known_as(None, Some(id));
    let agent = code.agent_own || AGENT_OWNERS.iter().any(|(_, team, owner)| code.team_id == Some(*team) && id == *owner);
    code.team_id.is_some_and(|team| !SIGNED_UPLOADERS.contains(&(team, id)))
        && !agent
        && !grant::interpreter(&names)
        && !grant::general_tool(&names)
        && !grant::uploader(&names)
}

/// The Google Cloud CLI's credential stores under `~/.config/gcloud`, with
/// the journals SQLite keeps beside its two databases while it writes them.
const GCLOUD_FILES: [&str; 5] = [
    "credentials.db",
    "credentials.db-journal",
    "access_tokens.db",
    "access_tokens.db-journal",
    "application_default_credentials.json",
];
/// The Azure CLI's token caches under `~/.azure`, in lower case.
const AZURE_FILES: [&str; 3] = ["msal_token_cache.json", "msal_token_cache.bin", "accesstokens.json"];

/// The coding agents' own login tokens (R-011), each readable from a
/// session only by its own agent ([`agent_owns`]): Codex, Claude Code,
/// Copilot CLI and OpenCode by their signatures, and Gemini CLI, Aider, Kiro
/// CLI, Cline and OpenClaw, scripts or programs with no signing identity to
/// know them by, by being the agent's own process in a session of their own.
/// The GitHub Copilot editor plugins' tokens have no reader in any session.
pub const CODEX_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Codex login token",
    credential: Credential::CodexLogin,
    tier: Tier::One,
};
pub const CLAUDE_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Claude Code login token",
    credential: Credential::ClaudeLogin,
    tier: Tier::One,
};
pub const GEMINI_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Gemini CLI login token",
    credential: Credential::GeminiLogin,
    tier: Tier::One,
};
pub const COPILOT_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "GitHub Copilot token",
    credential: Credential::CopilotLogin,
    tier: Tier::One,
};
pub const COPILOT_CLI_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Copilot CLI login token",
    credential: Credential::CopilotCliLogin,
    tier: Tier::One,
};
pub const OPENCODE_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "OpenCode login token",
    credential: Credential::OpenCodeLogin,
    tier: Tier::One,
};
pub const AIDER_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Aider login key",
    credential: Credential::AiderLogin,
    tier: Tier::One,
};
pub const KIRO_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Kiro CLI or Amazon Q login",
    credential: Credential::KiroLogin,
    tier: Tier::One,
};
pub const CLINE_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "Cline login or provider key",
    credential: Credential::ClineLogin,
    tier: Tier::One,
};
pub const OPENCLAW_LOGIN: Protected = Protected {
    rule: "R-011",
    what: "OpenClaw login or key",
    credential: Credential::OpenClawLogin,
    tier: Tier::One,
};
/// Kiro CLI's and Amazon Q's database, which holds the login, and the files
/// SQLite keeps beside it that hold what was last written to it.
const KIRO_FILES: [&str; 3] = ["data.sqlite3", "data.sqlite3-wal", "data.sqlite3-journal"];
/// Cline's database of its connectors' credentials.
const CLINE_FILES: [&str; 3] = ["connectors.db", "connectors.db-wal", "connectors.db-journal"];
/// OpenClaw's database of its shared sign-ins, secrets and tokens.
const OPENCLAW_FILES: [&str; 3] = ["openclaw.sqlite", "openclaw.sqlite-wal", "openclaw.sqlite-journal"];
/// What holds one of OpenClaw's agents' sign-ins in that agent's own folder;
/// the last two an older version's.
const OPENCLAW_AGENT_FILES: [&str; 5] =
    ["openclaw-agent.sqlite", "openclaw-agent.sqlite-wal", "openclaw-agent.sqlite-journal", "auth-profiles.json", "auth.json"];
/// The signed agents that own their logins (R-011), and, where `persist`
/// names them, their own settings: the credential, and the team ID and
/// signing identifier the installer's root rule names the agent by. Fixed
/// rather than configured, since a login has one reader, its own agent,
/// however that agent was installed: npm's and the native installer's
/// builds are signed alike. GitHub signs Copilot CLI's native binary, which
/// its Node loader starts and which reads the login, with the same team as
/// `gh`, so the identifier matters as much as the team.
const AGENT_OWNERS: [(Credential, &str, &str); 4] = [
    (Credential::CodexLogin, "2DC432GLL2", "codex"),
    (Credential::ClaudeLogin, "Q6L2SF6YDW", "com.anthropic.claude-code"),
    (Credential::CopilotCliLogin, "VEKTX9H2N7", "copilot"),
    (Credential::OpenCodeLogin, "5NZ4Q7NXJ4", "opencode"),
];

/// The agents known by no signature, most of them scripts, that own their
/// logins (R-011): the credential, and the agent whose own process
/// ([`Code::agent_own`]) in a session of its own kind reads it.
const SCRIPT_OWNERS: [(Credential, AgentKind); 5] = [
    (Credential::GeminiLogin, AgentKind::GeminiCli),
    (Credential::AiderLogin, AgentKind::Aider),
    (Credential::KiroLogin, AgentKind::KiroCli),
    (Credential::ClineLogin, AgentKind::Cline),
    (Credential::OpenClawLogin, AgentKind::OpenClaw),
];

/// Whether `code` is the signed agent that owns `credential`, with a
/// signature that can be trusted now, and not started with a `DYLD_`
/// variable ([`Code::may_stand`]).
pub fn owns(credential: Credential, code: &Code<'_>) -> bool {
    code.trustworthy()
        && code.may_stand()
        && AGENT_OWNERS
            .iter()
            .any(|(c, team, id)| *c == credential && code.team_id == Some(*team) && code.signing_id == Some(*id))
}

/// Whether `code` is a coding agent's own program: a signed agent's
/// ([`owns`]), or the own process of an agent that is a script
/// ([`Code::agent_own`]).
pub fn agents_own_program(code: &Code<'_>) -> bool {
    (code.agent_own && code.may_stand()) || AGENT_OWNERS.iter().any(|(credential, _, _)| owns(*credential, code))
}

/// Whether the process opening `credential` from the session `agent` is the
/// agent that owns it: a signed agent by its signature ([`owns`]), in any
/// session; or an agent that is a script by being that agent's own process,
/// in a session of that agent's kind.
pub fn agent_owns(credential: Credential, agent: &AgentTag, code: &Code<'_>) -> bool {
    owns(credential, code)
        || (code.agent_own
            && code.may_stand()
            && SCRIPT_OWNERS.iter().any(|(c, kind)| *c == credential && *kind == agent.kind))
}

/// [`agent_owns`] on `platform`. On Linux, where programs carry no
/// signature Guard reads, a signed agent ([`AGENT_OWNERS`]) is known as an
/// agent that is a script is: by being its session's own agent process
/// ([`Code::agent_own`]), in a session of its kind, started with no loader
/// variable. An agent started inside another's session stays in the outer
/// one (`lineage`), so only a session root the developer started is ever
/// an agent's own process.
pub fn agent_owns_on(platform: Platform, credential: Credential, agent: &AgentTag, code: &Code<'_>) -> bool {
    agent_owns(credential, agent, code)
        || (platform == Platform::Linux && code.agent_own && code.may_stand() && signed_owner_kind(credential) == Some(agent.kind))
}

/// The agent whose login `credential` is, for the agents known by their
/// signature on macOS ([`AGENT_OWNERS`]).
pub(crate) fn signed_owner_kind(credential: Credential) -> Option<model::AgentKind> {
    match credential {
        Credential::ClaudeLogin => Some(model::AgentKind::ClaudeCode),
        Credential::CodexLogin => Some(model::AgentKind::Codex),
        Credential::CopilotCliLogin => Some(model::AgentKind::CopilotCli),
        Credential::OpenCodeLogin => Some(model::AgentKind::OpenCode),
        _ => None,
    }
}

/// An SSH agent's socket. Whoever connects can have the agent sign with
/// the keys it holds, so a key an agent session cannot read could still be
/// used through it. The socket stands for the SSH keys: `ssh`, their
/// consumer, may connect to it from an agent session, and nothing else may.
/// It is the only way a session uses a key: no consumer opens a key file
/// ([`consumer_opens`]).
pub const AGENT_SOCKET: Protected = Protected {
    rule: "R-007",
    what: "SSH agent socket",
    credential: Credential::SshKey,
    tier: Tier::One,
};

/// Code-signing flags, from `kern/cs_blobs.h` in the macOS 26.5 SDK.
pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
pub const CS_DEBUGGED: u32 = 0x1000_0000;

/// The opening process's code identity, as Endpoint Security reports it at
/// the open, or on Linux what the daemon read of its executable file
/// ([`FileFacts`]), and, for an agent that is a script, whether it is the
/// agent's own process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code<'a> {
    pub signing_id: Option<&'a str>,
    pub team_id: Option<&'a str>,
    pub platform: bool,
    pub cdhash: [u8; 20],
    pub cs_flags: u32,
    /// Whether this is its session's own agent process, in a session an
    /// agent that is a script started: lineage's `Tracker::is_own`, never
    /// Endpoint Security's. A script has no code identity, so this stands
    /// for one. False for every other process.
    pub agent_own: bool,
    /// Whether this process image was started with a `DYLD_` variable that
    /// can load other code (`lineage::LOADING_DYLD_VARIABLES`) in its
    /// environment: lineage's `Tracker::started_with_dyld`, from the exec's
    /// environment or, for a process already running, the seed's reading of
    /// it. False when not known.
    pub dyld_env: bool,
    /// On Linux, what the daemon read of the executable file, for a
    /// consumer named by its file ([`Identity::File`]). None on macOS, and
    /// on Linux for a program no such consumer names.
    pub file: Option<FileFacts<'a>>,
}

/// What the Linux daemon read of a process's executable file, which a
/// consumer named by its file ([`Identity::File`]) is judged by. Policy only
/// compares these: reading the file, its owners and its digest is the
/// daemon's job, and checking the digest against the package manager's
/// record the installer's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFacts<'a> {
    /// The running image's path as the kernel reports it, every link
    /// resolved (`/proc/PID/exe`).
    pub path: &'a str,
    /// The SHA-256 of that file's contents, as the daemon computed it; None
    /// where it computed none.
    pub sha256: Option<[u8; 32]>,
    /// Whether the file at `path` is the image the process runs, and it and
    /// every folder above it are root's and writable by no one else, so that
    /// only root could have put it there or changed it.
    pub roots_alone: bool,
    /// Whether another process may have read or changed the running code
    /// or memory, as far as the daemon can tell: the process had a tracer
    /// at the open (`TracerPid` in `/proc/PID/status`), that could not be
    /// read, Yama's `ptrace_scope` is, or since the daemon started was,
    /// below 2, or could not be read, or the process runs in a user
    /// namespace other than the initial one. A tracer read at the open
    /// shows only one attached then: with `ptrace_scope` at 1, as on the
    /// hosted runner, a session may attach to a consumer it started and
    /// change its code before the open, then let go, or write through
    /// `/proc/PID/mem` without attaching, and at 0 any process of the user
    /// may; and one may attach after the open. At 2 only a process with
    /// `CAP_SYS_PTRACE` in the target's user namespace may, which no
    /// process of the user holds in the initial namespace but every one
    /// holds in a namespace it made; at 3 none may (`ptrace(2)`). So the
    /// daemon marks any lower scope, or a consumer outside the initial
    /// namespace, as traced (`binding::attach_blocked` in
    /// `crates/linux-client`).
    pub traced: bool,
    /// Whether code root does not own alone could be in the process: a
    /// loader variable that loads other code (`LD_PRELOAD`,
    /// `LD_LIBRARY_PATH` or `LD_AUDIT`, from `ld.so(8)`) naming a place that
    /// is not root's alone, or a file mapped executable that is not. The
    /// Linux counterpart of [`Code::dyld_env`].
    pub foreign_code: bool,
}

impl FileFacts<'_> {
    /// Whether nothing can have changed the running code through a
    /// debugger, as far as the daemon can know: no tracer at the open, and
    /// a `ptrace_scope` that keeps every process of the user out
    /// ([`FileFacts::traced`]).
    fn trustworthy(&self) -> bool {
        !self.traced
    }
}

impl Code<'_> {
    /// Code nothing is known about: it matches no consumer.
    pub const UNKNOWN: Code<'static> = Code {
        signing_id: None,
        team_id: None,
        platform: false,
        cdhash: [0; 20],
        cs_flags: 0,
        agent_own: false,
        dyld_env: false,
        file: None,
    };

    /// Whether the signature can be trusted for this process right now: it
    /// is still valid, and nothing can have changed the running code through
    /// a debugger.
    fn trustworthy(&self) -> bool {
        self.cs_flags & CS_VALID != 0 && self.cs_flags & (CS_DEBUGGED | CS_GET_TASK_ALLOW) == 0
    }

    /// Whether this process may stand as a credential's consumer, or as an
    /// agent owning its login: not if its image was started with a `DYLD_`
    /// variable in its environment that can load other code into it, such
    /// as `DYLD_INSERT_LIBRARIES` (ATT&CK T1574.006); that code would run
    /// inside a process trusted with the credential. Apple's hardened
    /// runtime already ignores these variables for platform binaries and
    /// hardened programs, so only builds without it, such as Homebrew's ad
    /// hoc `kubectl`, are at risk. The check is made for every program all
    /// the same: one rule, which does not rely on reading the code-signing
    /// flags right. An exception or a pause does not ask it. On Linux the
    /// same holds for a loader variable or an executable mapping that could
    /// have put code in the process that root does not own alone
    /// ([`FileFacts::foreign_code`]).
    fn may_stand(&self) -> bool {
        !self.dyld_env && !self.file.is_some_and(|f| f.foreign_code)
    }
}

/// How a consumer's code is recognised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// An Apple platform binary with this signing identifier.
    Platform(String),
    /// This signing identifier under this team ID. A team ID cannot be
    /// claimed by an ad hoc signature, so the pair cannot be copied.
    Team { team: String, id: String },
    /// Exactly this code directory hash. For ad hoc signed builds, whose
    /// identifier anyone can choose.
    CdHash([u8; 20]),
    /// The program in exactly this file, by its absolute path, whose
    /// contents have this SHA-256: for Linux, whose programs carry no
    /// signature Guard reads. It matches only while the file and every
    /// folder above it are root's alone ([`FileFacts::roots_alone`]), so a
    /// byte-identical copy anywhere else, or the file in a folder another
    /// user can write, is not it. The installer records the digest after
    /// checking the file against the package manager's record.
    File { path: String, sha256: [u8; 32] },
}

impl Identity {
    /// Whether `code` is this identity, with code that can be trusted for
    /// this process right now. The trust check belongs here because every
    /// allowance that hangs on identity, a consumer binding or a tool
    /// exception alike, must refuse a process whose running code could have
    /// been changed through a debugger or an invalid signature: for Apple's
    /// three kinds, by the code-signing flags; for a file, by its tracer.
    pub fn matches(&self, code: &Code<'_>) -> bool {
        match self {
            Identity::File { path, sha256 } => code.file.is_some_and(|f| {
                f.trustworthy() && f.roots_alone && f.path == path.as_str() && f.sha256 == Some(*sha256)
            }),
            _ if !code.trustworthy() => false,
            Identity::Platform(id) => code.platform && code.signing_id == Some(id.as_str()),
            Identity::Team { team, id } => code.team_id == Some(team.as_str()) && code.signing_id == Some(id.as_str()),
            Identity::CdHash(h) => &code.cdhash == h,
        }
    }

    /// Parse a code identity on macOS as a consumer's is written, without
    /// its name: `platform:ID`, `team:TEAMID:ID` or `cdhash:HEX`. Never by
    /// path: a known reader of decoys is named as consumers are
    /// (`canary`).
    pub fn parse_mac(spec: &str) -> Result<Identity, String> {
        match spec.split_once(':') {
            Some(("platform", id)) if !id.is_empty() && !id.contains(':') => Ok(Identity::Platform(id.to_owned())),
            Some(("team", rest)) => match rest.split_once(':') {
                Some((team, id))
                    if team.len() == 10
                        && team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        && !id.is_empty()
                        && !id.contains(':') =>
                {
                    Ok(Identity::Team { team: team.to_owned(), id: id.to_owned() })
                }
                _ => Err(format!("{spec:?}: the team form is team:TEAMID:ID")),
            },
            Some(("cdhash", hex)) => parse_cdhash(hex).map(Identity::CdHash).ok_or_else(|| format!("{spec:?}: a cdhash is 40 hex digits")),
            _ => Err(format!("{spec:?}: an identity is platform:ID, team:TEAMID:ID or cdhash:HEX")),
        }
    }
}

/// A credential's own consumer, allowed to open that credential from an
/// agent session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consumer {
    pub name: String,
    pub credential: Credential,
    pub identity: Identity,
}

impl Consumer {
    /// Parse `NAME:platform:ID`, `NAME:team:TEAMID:ID`, `NAME:cdhash:HEX` or,
    /// for Linux, `NAME:file:/PATH:sha256:HEX` ([`Identity::File`]), the path
    /// as the kernel reports a running program's: absolute, with no link and
    /// no empty, `.` or `..` component, since it is compared exactly.
    /// NAME says which credential the consumer may open: ssh (the SSH
    /// agent's socket, to connect to, and links beside the keys; never the
    /// keys themselves, [`consumer_opens`]), git (the git credential
    /// store), gh (the GitHub CLI's token file), aws (the AWS files), npm
    /// (`~/.npmrc`), netrc (`~/.netrc`), registry (the registry publishing
    /// tokens), kubectl (`~/.kube/config`), docker
    /// (`~/.docker/config.json`) or terraform (Terraform's tokens). The
    /// agents' logins are their agents' own ([`owns`]), never a
    /// consumer's, and the Google Cloud and Azure CLIs, being scripts, can
    /// have none.
    pub fn parse(spec: &str) -> Result<Consumer, String> {
        let mut parts = spec.splitn(3, ':');
        let (name, form, rest) = match (parts.next(), parts.next(), parts.next()) {
            (Some(n), Some(f), Some(r)) if !n.is_empty() && !r.is_empty() => (n, f, r),
            _ => return Err(format!("consumer {spec:?}: expected NAME:FORM:VALUE")),
        };
        let credential = match name {
            "ssh" => Credential::SshKey,
            "git" => Credential::GitCredentials,
            "gh" => Credential::GhHosts,
            "aws" => Credential::Aws,
            "npm" => Credential::Npmrc,
            "netrc" => Credential::Netrc,
            "registry" => Credential::RegistryToken,
            "kubectl" => Credential::KubeConfig,
            "docker" => Credential::DockerConfig,
            "terraform" => Credential::TerraformToken,
            _ => {
                return Err(format!(
                    "consumer {spec:?}: unknown consumer {name:?} (ssh, git, gh, aws, npm, netrc, registry, kubectl, docker or terraform)"
                ));
            }
        };
        let identity = match form {
            "platform" => Identity::Platform(rest.to_owned()),
            "team" => match rest.split_once(':') {
                // Apple team IDs are ten upper-case letters and digits.
                Some((team, id))
                    if team.len() == 10
                        && team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        && !id.is_empty() =>
                {
                    Identity::Team {
                        team: team.to_owned(),
                        id: id.to_owned(),
                    }
                }
                _ => return Err(format!("consumer {spec:?}: team form is NAME:team:TEAMID:ID")),
            },
            "cdhash" => Identity::CdHash(
                parse_cdhash(rest).ok_or_else(|| format!("consumer {spec:?}: a cdhash is 40 hex digits"))?,
            ),
            "file" => parse_file(rest).ok_or_else(|| {
                format!("consumer {spec:?}: file form is NAME:file:/PATH:sha256:HEX, an absolute path with no empty, `.` or `..` part and 64 hex digits")
            })?,
            _ => return Err(format!("consumer {spec:?}: form must be platform, team, cdhash or file")),
        };
        Ok(Consumer {
            name: name.to_owned(),
            credential,
            identity,
        })
    }

    /// Whether `code` is this consumer, and not started with a `DYLD_`
    /// variable ([`Code::may_stand`]).
    pub fn matches(&self, code: &Code<'_>) -> bool {
        code.may_stand() && self.identity.matches(code)
    }
}

/// `/PATH:sha256:HEX` to a file's identity ([`Consumer::parse`]). Split
/// from the right, so a path may hold a colon.
fn parse_file(rest: &str) -> Option<Identity> {
    let (rest, hex) = rest.rsplit_once(':')?;
    let (path, algorithm) = rest.rsplit_once(':')?;
    let plain = path.strip_prefix('/').is_some_and(|p| p.split('/').all(|c| !c.is_empty() && c != "." && c != ".."));
    if algorithm != "sha256" || !plain {
        return None;
    }
    Some(Identity::File { path: path.to_owned(), sha256: parse_hex(hex)? })
}

/// 40 hex digits, either case, to a code directory hash.
pub fn parse_cdhash(hex: &str) -> Option<[u8; 20]> {
    parse_hex(hex)
}

/// Twice N hex digits, either case, to N bytes. Digits alone: a pair is
/// not read by `from_str_radix` until each is known a digit, since it
/// takes a leading `+`.
fn parse_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != 2 * N || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A code directory hash as 40 lower-case hex digits.
pub fn cdhash_hex(h: &[u8; 20]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// A SHA-256 as 64 lower-case hex digits.
pub fn sha256_hex(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// The open decision. A protected file opened from an agent session (or an
/// install script's tree) is denied, unless the opener is that credential's
/// own consumer, and no consumer opens an SSH private key
/// ([`consumer_opens`]). Opened outside any agent session it is allowed,
/// with the rule recorded so the developer's own access shows in the log.
/// The homes and folders are the host's ([`decide_open_on`]).
pub fn decide_open(path: &str, agent: Option<&AgentTag>, code: &Code<'_>, consumers: &[Consumer]) -> Decision {
    decide_open_on(RULES, path, agent, code, consumers)
}

/// [`decide_open`] with the homes and folders of `platform`.
pub fn decide_open_on(
    platform: Platform,
    path: &str,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_protected_open(protected_on(platform, path), agent, code, consumers)
}

/// Whether a credential's own consumer may open its file from a session.
/// Not an SSH private key's: `ssh`, its consumer, hands a key it reads from
/// a file to an agent its caller names, so a session could have the key for
/// good. Sessions use keys through the developer's own agent instead, which
/// `ssh` may still reach ([`decide_connect`], R-007); `ssh` also still links
/// its multiplexing sockets in `~/.ssh` ([`decide_link_in`]).
pub fn consumer_opens(p: Protected) -> bool {
    p.credential != Credential::SshKey
}

/// Whether a program is Apple's `ssh`, by its signing identifier on a
/// platform binary: an ad hoc signature may claim the identifier, but not
/// platform status, so a program that only calls itself ssh is not ssh.
pub fn apple_ssh(signing_id: Option<&str>, platform: bool) -> bool {
    platform && signing_id == Some("com.apple.ssh")
}

/// Whether a program is Apple's `sshd` or the part it runs a sign-in in, known
/// as [`apple_ssh`] knows `ssh`.
pub fn apple_sshd(signing_id: Option<&str>, platform: bool) -> bool {
    platform && matches!(signing_id, Some("com.apple.sshd" | "com.apple.sshd-session"))
}

/// The key file by which a refused open is told once per session, each
/// later one of it in that session being only recorded: Apple's `ssh`
/// ([`apple_ssh`]) refused an SSH private key, `key` being the key's path
/// as protected. `ssh` opens the default key files even when the
/// developer's SSH agent holds the key, and signs in through the agent all
/// the same (measured on macOS 26), so each of its runs would otherwise be told
/// again. Every open is still refused. None for any other decision, which is
/// told every time: another program refused a key, `ssh` refused another
/// credential, and anything let through.
pub fn told_once_by_open(d: &Decision, code: &Code<'_>, key: &str) -> Option<String> {
    let refused_key = d.would == Verdict::Deny && d.rule == Some(SSH.rule);
    (refused_key && apple_ssh(code.signing_id, code.platform)).then(|| key.to_owned())
}

/// The open decision for a file already known to be protected, or not: by
/// its path, or by its inode under another name (`Index`).
pub fn decide_protected_open(
    protected: Option<Protected>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_protected_open_on(Platform::MacOs, protected, agent, code, consumers)
}

/// [`decide_protected_open`] with `platform`'s way of knowing an agent's
/// own process ([`agent_owns_on`]).
pub fn decide_protected_open_on(
    platform: Platform,
    protected: Option<Protected>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    match (protected, agent) {
        // An agent reading its own login, as it does many times a session,
        // is no decision worth a record.
        (Some(p), Some(t)) if agent_owns_on(platform, p.credential, t, code) => Decision {
            would: Verdict::Allow,
            rule: None,
            reason: "the agent's own login, read by the agent itself",
        },
        (Some(p), Some(_)) if consumer_opens(p) && consumers.iter().any(|c| c.credential == p.credential && c.matches(code)) => {
            Decision {
                would: Verdict::Allow,
                rule: Some(p.rule),
                reason: "the credential's own consumer, by code identity",
            }
        }
        (Some(p), Some(_)) if p.credential == Credential::LoginKeychain && keychain_client(code, consumers) => Decision {
            would: Verdict::Allow,
            rule: Some(p.rule),
            reason: "a Keychain client, by the kind of code it is",
        },
        (Some(p), Some(_)) => Decision {
            would: Verdict::Deny,
            rule: Some(p.rule),
            reason: "protected credential file opened from an agent session",
        },
        // Every login, service and backup opens the machine's own secrets,
        // and a mail app its store.
        // `guardd-linux` leaves them out of its record itself.
        (Some(p), None) if platform == Platform::MacOs && opened_all_day(p) => Decision {
            would: Verdict::Allow,
            rule: None,
            reason: if system::is_system(p) {
                "the machine's own secret, opened outside any agent session"
            } else {
                "a private record, opened outside any agent session"
            },
        },
        (Some(p), None) => Decision {
            would: Verdict::Allow,
            rule: Some(p.rule),
            reason: "protected credential file opened outside any agent session",
        },
        (None, _) => Decision {
            would: Verdict::Allow,
            rule: None,
            reason: "not a protected file",
        },
    }
}

/// Whether the system or the developer's own apps open files of `p`'s kind all
/// the time: the machine's own secrets, and a person's private records.
/// Recorded, those opens would push the refusals out of the decision log.
pub fn opened_all_day(p: Protected) -> bool {
    system::is_system(p) || p.rule == records::RULE
}

/// Open flags from `sys/fcntl.h`, as Endpoint Security reports them in an
/// open's `fflag`.
const FWRITE: i32 = 0x0002;
const O_APPEND: i32 = 0x0008;
const O_TRUNC: i32 = 0x0400;

/// Whether an open's flags can change the file: for writing, appending or
/// truncating.
pub fn open_writes(fflag: i32) -> bool {
    fflag & (FWRITE | O_APPEND | O_TRUNC) != 0
}

/// Whether an open's flags empty the file first.
pub fn open_truncates(fflag: i32) -> bool {
    fflag & O_TRUNC != 0
}

/// The open decision with the open's access. A read is decided as
/// [`decide_protected_open`] decides it. A write from a session is refused
/// even to the credential's own consumer, so that an agent cannot have
/// `aws configure` or `gh auth` rewrite a credential; the one exception is
/// an agent's own login (R-011), which the agent itself, and only the
/// agent ([`agent_owns`]), rewrites whenever it renews the login. Outside
/// any session nothing changes.
pub fn decide_open_access(
    protected: Option<Protected>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
    writes: bool,
) -> Decision {
    decide_open_access_on(Platform::MacOs, protected, agent, code, consumers, writes)
}

/// [`decide_open_access`] with `platform`'s way of knowing an agent's own
/// process ([`agent_owns_on`]): on Linux a signed agent owns its login by
/// being its session's own agent process, since Linux programs carry no
/// signature.
pub fn decide_open_access_on(
    platform: Platform,
    protected: Option<Protected>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
    writes: bool,
) -> Decision {
    let base = decide_protected_open_on(platform, protected, agent, code, consumers);
    match (protected, agent) {
        (Some(p), Some(t)) if writes && base.would == Verdict::Allow => {
            if agent_owns_on(platform, p.credential, t, code) {
                return Decision {
                    reason: "the agent's own login, rewritten by the agent itself",
                    ..base
                };
            }
            refused_write(p)
        }
        _ => base,
    }
}

/// A session's open of a credential for writing, refused even to the
/// credential's own consumer.
pub fn refused_write(p: Protected) -> Decision {
    Decision {
        would: Verdict::Deny,
        rule: Some(p.rule),
        reason: "protected credential file opened for writing from an agent session",
    }
}

/// Whether `path` is a file its credential's own tool renews by itself as it
/// runs and that names no program: one straight in a cache folder of the AWS
/// CLI's, `~/.aws/sso/cache`, which holds the session `aws sso login` starts,
/// `login/cache`, that of `aws login`, or `cli/cache`, the credentials of
/// roles. A session running a bound `aws` can put another identity there or
/// clear it. Not `~/.kube/gke_gcloud_auth_plugin_cache`, which Google's
/// plugin writes and `kubectl`, the consumer of that folder, never does.
pub fn token_cache_on(platform: Platform, path: &str) -> bool {
    let Some(parts) = normalise(path) else { return false };
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    matches!(below_home(platform, &all), Some([".aws", "sso" | "cli" | "login", "cache", _]))
}

/// The connect decision, for a socket already known to be an agent's
/// socket or a protected file, or not. From an agent session it is denied,
/// unless the connecting process is that credential's own consumer: for an
/// agent socket, `ssh`, so that `git push` over SSH keeps working. Outside
/// any agent session it is allowed, with the rule recorded.
pub fn decide_connect(
    guarded: Option<Protected>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    match (guarded, agent) {
        (Some(p), Some(_)) if consumers.iter().any(|c| c.credential == p.credential && c.matches(code)) => Decision {
            would: Verdict::Allow,
            rule: Some(p.rule),
            reason: "the credential's own consumer, by code identity",
        },
        (Some(p), Some(_)) => Decision {
            would: Verdict::Deny,
            rule: Some(p.rule),
            reason: "agent socket connected to from an agent session",
        },
        (Some(p), None) => Decision {
            would: Verdict::Allow,
            rule: Some(p.rule),
            reason: "agent socket connected to outside any agent session",
        },
        (None, _) => Decision {
            would: Verdict::Allow,
            rule: None,
            reason: "not an agent socket",
        },
    }
}

/// How R-007 sees an SSH agent's socket of an account whose agent is
/// behind Guard's SSH agent proxy on macOS, by the socket's owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fronted {
    /// The account's agent is not behind the proxy, or the socket is none the
    /// proxy concerns: judged as any other.
    Not,
    /// The account's proxy's own socket, as its proxy named it: `ssh`
    /// alone, R-007's consumer, as for any agent socket.
    Proxy,
    /// Behind the proxy: any socket launchd made for a job in the
    /// account's login but the proxy's, the keys' job's among them; every
    /// socket the keys' agent listens on, its own in `~/.ssh/agent` among
    /// them, by inode, which acts where R-007 names the socket
    /// an agent's, by its path or its index; and the agent the proxy fronts,
    /// if it fronts another.
    Behind,
    /// An agent's socket of the account's whose listener could not be told
    /// in time, so it may be the keys' agent's: refused as one behind the
    /// proxy is, failing closed, and told as what it is.
    Unsure,
}

/// [`decide_connect`] for an account whose agent is behind Guard's proxy:
/// a socket behind it is refused to every session process, `ssh` included,
/// so that a session's `ssh` reaches the keys only through the proxy, which
/// refuses its forwarding. Outside every session nothing changes.
pub fn decide_connect_fronted(
    guarded: Option<Protected>,
    fronted: Fronted,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    match (guarded, fronted, agent) {
        (Some(p), Fronted::Behind, Some(_)) if p == AGENT_SOCKET => Decision {
            would: Verdict::Deny,
            rule: Some(p.rule),
            reason: "an SSH agent's socket behind Guard's SSH agent, connected to from an agent session",
        },
        (Some(p), Fronted::Unsure, Some(_)) if p == AGENT_SOCKET => Decision {
            would: Verdict::Deny,
            rule: Some(p.rule),
            reason: "an SSH agent's socket whose listener could not be told in time, connected to from an agent session",
        },
        _ => decide_connect(guarded, agent, code, consumers),
    }
}

/// The decision for a hard link, rename, clone or exchange. Each of
/// these reaches a file under another name without opening it, so a later
/// open of the new name would not match the protected path. From an agent
/// session, the operation is denied if either end is a protected file or a
/// folder holding protected files, unless the actor is the consumer of every
/// protected credential involved (`gh` rewriting its own token file by
/// rename, say). A folder above protected files has no consumer. Outside any
/// agent session it is allowed, with the rule recorded. `is_dir` says the
/// source is a folder: only a folder can carry protected files with it, so
/// renaming `~/.ssh/known_hosts` is not a move of a protected folder. An
/// agent socket counts as a protected file here, so an agent session
/// cannot give one a name the socket rule would not know. The homes and
/// places are the host's ([`decide_move_on`]).
pub fn decide_move(
    source: &str,
    destination: &str,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_move_on(RULES, source, destination, is_dir, agent, code, consumers)
}

/// [`decide_move`] with the homes and places of `platform`.
pub fn decide_move_on(
    platform: Platform,
    source: &str,
    destination: &str,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_move_known_on(platform, (source, None), (destination, None), is_dir, agent, code, consumers)
}

/// One end of a link, rename, clone or exchange: its path, and its
/// protection when already known by its inode ([`Index::lookup`]), or None
/// to judge it by its path alone.
pub type End<'a> = (&'a str, Option<Protected>);

/// [`decide_move`], with either end's protection known by its inode
/// whatever its path, as an SSH agent's socket known by who made it lies
/// at a path no rule names (R-007). The homes and places are the host's.
pub fn decide_move_known(
    source: End<'_>,
    destination: End<'_>,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_move_known_on(RULES, source, destination, is_dir, agent, code, consumers)
}

/// [`decide_move_known`] with the homes and places of `platform`.
fn decide_move_known_on(
    platform: Platform,
    source: End<'_>,
    destination: End<'_>,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    let involved: Vec<Protected> = [source, destination]
        .iter()
        .filter_map(|(p, known)| known.or_else(|| guarded_on(platform, p)).or_else(|| if is_dir { holds_protected_on(platform, p) } else { None }))
        .collect();
    let Some(first) = involved.first() else {
        return Decision {
            would: Verdict::Allow,
            rule: None,
            reason: "no protected file or folder involved",
        };
    };
    match agent {
        None => Decision {
            would: Verdict::Allow,
            // A mail app moves its messages all day ([`opened_all_day`]).
            rule: involved.iter().find(|p| !(platform == Platform::MacOs && p.rule == records::RULE)).map(|p| p.rule),
            reason: "protected file or folder moved outside any agent session",
        },
        Some(_)
            if involved.iter().all(|p| {
                owns(p.credential, code) || consumers.iter().any(|c| c.credential == p.credential && c.matches(code))
            }) =>
        {
            Decision {
                would: Verdict::Allow,
                rule: Some(first.rule),
                reason: "the credential's own consumer, by code identity",
            }
        }
        Some(_) => Decision {
            would: Verdict::Deny,
            rule: Some(first.rule),
            reason: MOVED,
        },
    }
}

/// Why a session's move of a protected file, or of a folder that holds one,
/// is refused.
pub const MOVED: &str = "protected file or folder linked, renamed, cloned or exchanged from an agent session";

/// The rename decision: [`decide_move`]'s, except that an agent that is a
/// script may have its own process rename a file onto its own login, as
/// it renews the login by writing a new file and renaming it over the old
/// (R-011). The signed agents already may, by [`owns`]. Anything else the
/// script agent's own process renames, its link, clone or exchange, and
/// any rename of a folder, are decided as for any other process. The homes
/// and places are the host's ([`decide_rename_on`]).
pub fn decide_rename(
    source: &str,
    destination: &str,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_rename_on(RULES, source, destination, is_dir, agent, code, consumers)
}

/// [`decide_rename`] with the homes and places of `platform`.
pub fn decide_rename_on(
    platform: Platform,
    source: &str,
    destination: &str,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_rename_known_on(platform, (source, None), (destination, None), is_dir, agent, code, consumers)
}

/// [`decide_rename`], with either end's protection known by its inode, as
/// for [`decide_move_known`]. The homes and places are the host's.
pub fn decide_rename_known(
    source: End<'_>,
    destination: End<'_>,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    decide_rename_known_on(RULES, source, destination, is_dir, agent, code, consumers)
}

/// [`decide_rename_known`] with the homes and places of `platform`.
fn decide_rename_known_on(
    platform: Platform,
    source: End<'_>,
    destination: End<'_>,
    is_dir: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
) -> Decision {
    let d = decide_move_known_on(platform, source, destination, is_dir, agent, code, consumers);
    let own = |(path, known): End<'_>, t: &AgentTag| known.or_else(|| guarded_on(platform, path)).map(|p| agent_owns(p.credential, t, code));
    match agent {
        Some(t)
            if d.would == Verdict::Deny
                && !is_dir
                && own(destination, t) == Some(true)
                && own(source, t) != Some(false) =>
        {
            Decision {
                would: Verdict::Allow,
                rule: d.rule,
                reason: "the agent's own login, renewed by the agent itself",
            }
        }
        _ => d,
    }
}

/// The decision for deleting or emptying a file, protected or not, by an
/// unlink or a truncate. From a session a protected credential is refused
/// under its rule, even to its consumer, as a write to it is
/// ([`decide_open_access`]); the one exception is an agent's own login,
/// removed by the agent itself ([`agent_owns`]), as its logout does.
/// Outside any session nothing changes. An SSH agent's socket, which the
/// caller passes as [`AGENT_SOCKET`] for an unlink alone, is refused as a
/// credential is: with it gone, a program of the session's could listen in
/// its place.
pub fn decide_remove(protected: Option<Protected>, agent: Option<&AgentTag>, code: &Code<'_>) -> Decision {
    match (protected, agent) {
        (Some(p), Some(t)) if agent_owns(p.credential, t, code) => Decision {
            would: Verdict::Allow,
            rule: None,
            reason: "the agent's own login, removed by the agent itself",
        },
        (Some(AGENT_SOCKET), Some(_)) => Decision {
            would: Verdict::Deny,
            rule: Some(AGENT_SOCKET.rule),
            reason: "an SSH agent's socket deleted from an agent session",
        },
        (Some(p), Some(_)) => Decision {
            would: Verdict::Deny,
            rule: Some(p.rule),
            reason: "protected credential file deleted or emptied from an agent session",
        },
        _ => Decision::ALLOW,
    }
}

/// The decision for binding a Unix-domain socket where an SSH agent's
/// socket belongs: `at_agent_path` says a path [`agent_socket`] knows, or one
/// where a socket an agent outside any session bound was, or is expected
/// ([`Index::agent_bound_at`]). From a session it is refused under R-007: a
/// program listening there would be handed whatever the developer's next
/// `ssh-add` or `ssh` sends their agent, their private keys among it. `ssh`,
/// the agent socket's consumer, connects to an agent and never stands for one,
/// so no one is excepted. A session's own `ssh-agent` may therefore not bind
/// its socket at those paths either. Outside any session nothing changes.
pub fn decide_bind(at_agent_path: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) if at_agent_path => Decision {
            would: Verdict::Deny,
            rule: Some(AGENT_SOCKET.rule),
            reason: "a socket bound where an SSH agent's socket belongs, from an agent session",
        },
        _ => Decision::ALLOW,
    }
}

/// The decision for a signal to an SSH agent's process
/// ([`ssh_agent_program`]), sent from `agent`'s session. An agent
/// ended removes its socket, and a program of the session's could then
/// listen in its place, so from a session it is refused under R-007, unless
/// it only asks whether the agent runs (signal 0) or the agent is the
/// session's own (`same_session`: in the same root session). Outside any
/// session nothing changes.
pub fn decide_signal_agent(signal: i32, agent: Option<&AgentTag>, same_session: bool) -> Decision {
    match agent {
        Some(_) if signal != 0 && !same_session => Decision {
            would: Verdict::Deny,
            rule: Some(AGENT_SOCKET.rule),
            reason: "a signal to an SSH agent from an agent session",
        },
        _ => Decision::ALLOW,
    }
}

/// The decision for a hard link or a symbolic link made at `path`, or a
/// file with other names or a symbolic link renamed or cloned there. A
/// program that renews a credential by writing a new file and renaming it
/// over the old would write the credential through such a link into
/// another file, and one that writes into its folder would write through a
/// link put where the folder belongs. So from a session, in a folder that
/// holds credentials itself, or at such a folder's own path while it is
/// absent ([`in_credential_folder`]), it is refused under that credential's
/// own rule, which no exception or pause uncovers; only the credential's
/// own consumer, or the signed agent that owns it, may, as for a move
/// ([`decide_move`]): `ssh` links its multiplexing sockets in place so.
/// Outside any session nothing changes.
pub fn decide_link_in(path: &str, agent: Option<&AgentTag>, code: &Code<'_>, consumers: &[Consumer]) -> Decision {
    let Some(p) = in_credential_folder(path).filter(|_| agent.is_some()) else {
        return Decision::ALLOW;
    };
    if owns(p.credential, code) || consumers.iter().any(|c| c.credential == p.credential && c.matches(code)) {
        return Decision {
            would: Verdict::Allow,
            rule: Some(p.rule),
            reason: "the credential's own consumer, by code identity",
        };
    }
    Decision {
        would: Verdict::Deny,
        rule: Some(p.rule),
        reason: "a link made in or at a credential's folder from an agent session",
    }
}

/// The credential whose folder holds `path` itself ([`credential_folder`]),
/// or whose folder `path` is: a link made at `~/.aws` while it is absent
/// would have the AWS CLI write its credentials through the link.
pub fn in_credential_folder(path: &str) -> Option<Protected> {
    let mut parts = normalise(path)?;
    let own = credential_folder_of(RULES, &parts);
    parts.pop()?;
    credential_folder_of(RULES, &parts).or(own)
}

/// Whether `dir` is a folder that holds protected credential files itself,
/// not only further down: the folder each protected file's rule names,
/// such as `~/.aws`, `~/.gemini` or `~/.local/share/opencode`, and any
/// folder inside one whose files are all protected, such as `~/.aws/sso`.
/// A folder only above them, such as `~/.config` or a home folder, is not.
pub fn credential_folder(dir: &str) -> Option<Protected> {
    credential_folder_on(RULES, dir)
}

/// [`credential_folder`] with the homes and folders of `platform`.
pub fn credential_folder_on(platform: Platform, dir: &str) -> Option<Protected> {
    credential_folder_of(platform, &normalise(dir)?)
}

fn credential_folder_of(platform: Platform, parts: &[String]) -> Option<Protected> {
    if let Some(p) = system::credential_folder(platform, &parts.iter().map(String::as_str).collect::<Vec<_>>()) {
        return Some(p);
    }
    let rest: Vec<&str> = below_home(platform, parts)?.iter().map(String::as_str).collect();
    if platform.macos_only(&rest) || platform.linux_only(&rest) {
        return None;
    }
    if let Some(p) = r019_credential_folder(&rest) {
        return Some(p);
    }
    if browsers::linux_store_folder(&rest) {
        return Some(BROWSER);
    }
    if let Some(p) = apps::credential_folder(platform, &rest) {
        return Some(p);
    }
    if let Some(p) = logins::credential_folder(&rest) {
        return Some(p);
    }
    if let Some(p) = records::credential_folder(platform, &rest) {
        return Some(p);
    }
    match rest.as_slice() {
        [".aws", "amazonq", ..] => Some(KIRO_LOGIN),
        [".aws", ..] => Some(AWS),
        [".ssh", "config.d" | "agent", ..] => None,
        [".ssh", ..] => Some(SSH),
        [".config", "gh"] => Some(GH_HOSTS),
        [".config", "git"] => Some(GIT_CREDENTIALS),
        [".cargo"] | [".gem"] => Some(REGISTRY),
        [".codex"] => Some(CODEX_LOGIN),
        [".claude"] => Some(CLAUDE_LOGIN),
        [".gemini"] => Some(GEMINI_LOGIN),
        [".config", "github-copilot"] => Some(COPILOT_LOGIN),
        [".copilot"] | [".copilot", "mcp-oauth-config" | "mcp-secrets", ..] => Some(COPILOT_CLI_LOGIN),
        [".local", "share", "opencode"] => Some(OPENCODE_LOGIN),
        [".aider"] => Some(AIDER_LOGIN),
        [".kiro"] | [".local", "share", "kiro-cli" | "amazon-q"] | ["library", "application support", "kiro-cli" | "amazon-q"] => Some(KIRO_LOGIN),
        [".cline", "data"] | [".cline", "data", "settings" | "db"] => Some(CLINE_LOGIN),
        [".openclaw", "state"] | [".openclaw", "agents", _, "agent"] | [".openclaw", "credentials" | "openclaw-id" | "node-openclaw-id", ..] => {
            Some(OPENCLAW_LOGIN)
        }
        [folder] if platform == Platform::MacOs && parts[0] == "users" && broker_hand_back_folder(folder) => Some(BROKER_HAND_BACK),
        [".kube"] | [".minikube"] | [".minikube", "profiles", _] => Some(KUBE),
        [".docker"] | [".docker", "machine", "certs"] => Some(DOCKER),
        [".terraform.d"] => Some(TERRAFORM),
        [".config", "gcloud"] => Some(GCLOUD),
        [".config", "gcloud", "legacy_credentials", _] => Some(GCLOUD),
        [".azure"] => Some(AZURE),
        ["library", "keychains"] => Some(LOGIN_KEYCHAIN),
        ["library", "keychains", _, ..] => Some(KEYCHAIN_DB),
        [".local", "share", "keyrings" | "kwalletd", ..] | [".gnome2", "keyrings", ..] => Some(DESKTOP_KEYRING),
        ["library", "cookies"] | ["library", "containers", "com.apple.safari", "data", "library", "cookies"] => Some(BROWSER),
        ["library", "application support", gecko, "profiles", _] if MACOS_GECKO.contains(gecko) => Some(BROWSER),
        // A Chromium root, or any folder inside it: a store may lie at any
        // depth below the root.
        ["library", "application support", after @ ..] => MACOS_CHROMIUM
            .iter()
            .any(|root| after.len() >= root.len() && after[..root.len()] == **root)
            .then_some(BROWSER),
        _ => None,
    }
}

/// The stores in a home that keep a file for each password, `pass`'s,
/// passage's and gopass's: a large one is looked through after everything
/// else, so that it costs the other places nothing.
pub const LARGE_STORES: [&str; 3] = [".password-store", ".passage/store", ".local/share/gopass/stores"];

/// Whether the folder at `path` is the git history of a password store, which
/// is protected by its path but not looked through: thousands of files, and
/// only older copies of what is in the store.
pub fn store_history(path: &str) -> bool {
    path.rsplit('/').next().is_some_and(|name| name.eq_ignore_ascii_case(".git")) && protected(path).is_some() && holds_protected(path).is_none()
}

/// Whether `path` is a folder that holds protected files: a home folder or
/// `/Users` itself, `~/.config`, `~/Library` and `~/Documents` and the
/// folders between them and a store, or any folder inside `~/.aws`,
/// `~/.ssh`, a browser's profile root, or a wallet's or password manager's
/// store (R-019). The credential returned is the store's, or `FOLDER` for a
/// folder above several.
pub fn holds_protected(path: &str) -> Option<Protected> {
    holds_protected_on(RULES, path)
}

/// [`holds_protected`] with the homes and folders of `platform`.
pub fn holds_protected_on(platform: Platform, path: &str) -> Option<Protected> {
    let parts = normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    // A folder an agent socket lives in.
    match all.as_slice() {
        ["private", "var", "run", dir] | ["var", "run", dir] | ["private", "tmp", dir] | ["tmp", dir]
            if dir.starts_with("com.apple.launchd.") || dir.starts_with("ssh-") =>
        {
            return Some(AGENT_SOCKET);
        }
        ["private", "var", "folders", _, _, "t", dir] | ["var", "folders", _, _, "t", dir] if dir.starts_with("ssh-") => {
            return Some(AGENT_SOCKET);
        }
        // The folder of 1Password's link to its agent's socket
        // ([`agent_socket_on`]).
        ["users", _, ".1password"] if platform == Platform::MacOs => return Some(AGENT_SOCKET),
        _ => {}
    }
    if platform.homes_folder(&parts) {
        return Some(FOLDER);
    }
    if let Some(p) = system::folder(platform, &all) {
        return Some(p);
    }
    let rest: Vec<&str> = below_home(platform, &parts)?.iter().map(String::as_str).collect();
    let rest = rest.as_slice();
    if platform.macos_only(rest) || platform.linux_only(rest) {
        return None;
    }
    // First, since a browser's folders lead to its wallet extensions' (R-019)
    // too.
    if let Some(p) = browsers::linux_holds(rest) {
        return Some(p);
    }
    if let Some(p) = r019_holds(rest) {
        return Some(p);
    }
    if let Some(p) = apps::holds(platform, rest) {
        return Some(p);
    }
    if let Some(p) = logins::holds(rest) {
        return Some(p);
    }
    if let Some(p) = records::holds(platform, rest) {
        return Some(p);
    }
    match rest {
        [] => Some(FOLDER),
        // Enpass keeps its vaults in it (R-019).
        ["documents"] => Some(FOLDER),
        [".aws", "amazonq", ..] => Some(KIRO_LOGIN),
        [".aws", ..] => Some(AWS),
        [".ssh"] => Some(SSH),
        [".ssh", "agent", ..] => Some(AGENT_SOCKET),
        [".ssh", "config.d", ..] => None,
        [".ssh", ..] => Some(SSH),
        [".config"] => Some(FOLDER),
        [".config", "gh", ..] => Some(GH_HOSTS),
        [".config", "git"] => Some(GIT_CREDENTIALS),
        // Only the folders themselves: each agent rewrites files inside its
        // own all the time.
        [".codex"] => Some(CODEX_LOGIN),
        [".claude"] => Some(CLAUDE_LOGIN),
        [".gemini"] => Some(GEMINI_LOGIN),
        [".config", "github-copilot"] => Some(COPILOT_LOGIN),
        [".copilot"] => Some(COPILOT_CLI_LOGIN),
        [".aider"] => Some(AIDER_LOGIN),
        [".kiro"] | [".local", "share", "kiro-cli" | "amazon-q"] | ["library", "application support", "kiro-cli" | "amazon-q"] => Some(KIRO_LOGIN),
        [".cline"] | [".cline", "data"] | [".cline", "data", "settings" | "db"] => Some(CLINE_LOGIN),
        [".openclaw"]
        | [".openclaw", "state" | "agents"]
        | [".openclaw", "agents", _]
        | [".openclaw", "agents", _, "agent"]
        | [".openclaw", "credentials" | "openclaw-id" | "node-openclaw-id", ..] => Some(OPENCLAW_LOGIN),
        [folder] if platform == Platform::MacOs && parts[0] == "users" && broker_hand_back_folder(folder) => Some(BROKER_HAND_BACK),
        [".local"] | [".local", "share"] => Some(FOLDER),
        [".local", "share", "opencode"] => Some(OPENCODE_LOGIN),
        [".local", "share", "keyrings" | "kwalletd", ..] | [".gnome2"] | [".gnome2", "keyrings", ..] => Some(DESKTOP_KEYRING),
        // Copilot CLI's MCP folders hold nothing but tokens, so any folder
        // inside them too, as for ~/.aws.
        [".copilot", "mcp-oauth-config" | "mcp-secrets", ..] => Some(COPILOT_CLI_LOGIN),
        // Only the folders themselves: cargo renames folders inside
        // ~/.cargo/registry all the time, and none holds a token. So for
        // the cloud and container tools' folders, whose credentials sit at
        // the top.
        [".cargo"] | [".gem"] => Some(REGISTRY),
        [".kube"] => Some(KUBE),
        // minikube's folder and its profiles' own, not its caches.
        [".minikube"] | [".minikube", "profiles"] | [".minikube", "profiles", _] => Some(KUBE),
        [".docker"] | [".docker", "machine"] | [".docker", "machine", "certs"] => Some(DOCKER),
        [".terraform.d"] => Some(TERRAFORM),
        [".config", "gcloud"] => Some(GCLOUD),
        // Each account's folder of older credentials holds nothing else.
        [".config", "gcloud", "legacy_credentials", ..] => Some(GCLOUD),
        [".azure"] => Some(AZURE),
        ["library", "keychains"] => Some(LOGIN_KEYCHAIN),
        ["library", "keychains", _, ..] => Some(KEYCHAIN_DB),
        ["library", "group containers"] => Some(FOLDER),
        ["library", "group containers", "2bua8c4s2c.com.1password", ..] => Some(AGENT_SOCKET),
        ["library", "containers", "com.maxgoedjen.secretive.secretagent", ..] => Some(AGENT_SOCKET),
        ["library"] | ["library", "application support"] | ["library", "containers"] => Some(FOLDER),
        ["library", "cookies", ..] => Some(BROWSER),
        ["library", "containers", "com.apple.safari", ..] => Some(BROWSER),
        ["library", "application support", gecko, ..] if MACOS_GECKO.contains(gecko) => Some(BROWSER),
        ["library", "application support", after @ ..] => {
            // A Chromium root, a folder above one (`Google` above `Chrome`),
            // or any folder inside one, such as a profile.
            MACOS_CHROMIUM
                .iter()
                .any(|root| {
                    let n = after.len().min(root.len());
                    after[..n] == root[..n]
                })
                .then_some(BROWSER)
        }
        _ => None,
    }
}

/// Whether `path` lies inside the folder `dir`, once both are normalised as
/// `protected` sees them. A path is not inside itself.
pub fn is_within(dir: &str, path: &str) -> bool {
    match (normalise(dir), normalise(path)) {
        (Some(d), Some(p)) => p.len() > d.len() && p[..d.len()] == d[..],
        _ => false,
    }
}

/// A map that forgets its least recently added or touched entries once it
/// holds `cap`.
#[derive(Debug)]
struct Bounded<K, V> {
    /// Each value with the stamp of its latest add or touch.
    map: std::collections::HashMap<K, (V, u64)>,
    /// Keys with a stamp, oldest first; one whose key is gone or has a newer
    /// stamp is stale and skipped.
    order: std::collections::VecDeque<(K, u64)>,
    stamp: u64,
    cap: usize,
}

impl<K: std::hash::Hash + Eq + Clone, V> Bounded<K, V> {
    fn new(cap: usize) -> Self {
        Bounded {
            map: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            stamp: 0,
            cap,
        }
    }

    fn get<Q: std::hash::Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.map.get(key).map(|(v, _)| v)
    }

    fn get_mut<Q: std::hash::Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.map.get_mut(key).map(|(v, _)| v)
    }

    fn contains(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    /// A new stamp for `key`, at the back of the order.
    fn stamp(&mut self, key: K) -> u64 {
        if self.order.len() >= 2 * self.cap {
            let map = &self.map;
            self.order.retain(|(k, s)| map.get(k).is_some_and(|(_, t)| t == s));
        }
        self.stamp += 1;
        self.order.push_back((key, self.stamp));
        self.stamp
    }

    /// Add `key`, or replace its value, as the newest entry, forgetting the
    /// least recent if full.
    fn insert(&mut self, key: K, value: V) {
        if !self.map.contains_key(&key) {
            while self.map.len() >= self.cap {
                let Some((old, s)) = self.order.pop_front() else { break };
                if self.map.get(&old).is_some_and(|(_, t)| *t == s) {
                    self.map.remove(&old);
                }
            }
        }
        let s = self.stamp(key.clone());
        self.map.insert(key, (value, s));
    }

    /// Make `key`, if present, the newest entry, keeping its value.
    fn touch(&mut self, key: &K) {
        if self.map.contains_key(key) {
            let s = self.stamp(key.clone());
            if let Some((_, t)) = self.map.get_mut(key) {
                *t = s;
            }
        }
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(v, _)| v)
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn keys(&self) -> impl Iterator<Item = &K> {
        self.map.keys()
    }

    /// Keys in the order they were last added or touched, oldest first.
    fn ordered_keys(&self) -> impl Iterator<Item = &K> {
        let map = &self.map;
        self.order.iter().filter(move |(k, s)| map.get(k).is_some_and(|(_, t)| t == s)).map(|(k, _)| k)
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        self.map.values().map(|(v, _)| v)
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.map.values_mut().map(|(v, _)| v)
    }

    /// The least recently added or touched key whose value `pick` takes.
    fn oldest(&self, pick: impl Fn(&V) -> bool) -> Option<K> {
        self.order
            .iter()
            .find(|(k, s)| self.map.get(k).is_some_and(|(v, t)| t == s && pick(v)))
            .map(|(k, _)| k.clone())
    }
}

/// The most files the index knows by inode.
pub const MAX_KNOWN: usize = 1 << 17;
/// The most clones the index expects by path, of files and of folders each.
pub const MAX_PENDING: usize = 1024;
/// The most SSH agents' sockets the index knows by who made them, of those
/// made in sessions and of those made outside any, each; and as many again
/// of each expected by path.
pub const MAX_AGENT_SOCKETS: usize = 1024;
/// The most of those made in sessions that one root session's agents may
/// have at once, by inode and by path each, so that one session forgets
/// only its own. A root session is the outermost: for a script started inside
/// an agent's session, the agent's, since an agent session starts a script
/// session of its own at will.
pub const AGENT_SOCKETS_PER_SESSION: usize = 16;

/// Protected files known by inode. A hard link, a rename, or a rename
/// of a folder above the file gives the same inode another path, which the
/// path rules alone would not recognise. `guardd` notes the inode of every
/// protected file it sees by its protected path, and of every clone made of
/// one; an open of a noted inode is then decided as the protected file.
///
/// Assumes an inode number is not reused for another file while `guardd`
/// runs, which holds for APFS object identifiers as far as is known
/// (unverified).
///
/// A clone's notification may arrive before its name is visible, so a clone
/// allowed from a protected file is also expected by its destination path
/// until its first open or move settles it to an inode.
///
/// The files noted before `pin_noted`, by the start-up scan, are never
/// forgotten, so no flood of other protected names can push a credential
/// that was already there out of the index. The rest is bounded, forgetting
/// the least recently noted first; noting a file again keeps it. A file
/// forgotten by inode is still protected by its path, and noted again when
/// next opened by it; only another name it was given before is then not
/// recognised.
///
/// SSH agents' sockets known by who made them ([`ssh_agent_program`]) are
/// kept apart (R-007), since many lie at paths no rule names, so that one
/// forgotten would not be recognised at all. So is one whose inode could
/// not be read when its agent bound it, expected by where it was bound
/// until first reached there, and then known by inode in the same part
/// Where each was bound is kept too, so that a session may not bind a socket in
/// its place, nor rename the folder that holds it.
#[derive(Debug)]
pub struct Index {
    pinned: std::collections::HashMap<(u64, u64), (Protected, String)>,
    by_inode: Bounded<(u64, u64), (Protected, String)>,
    /// Clones of protected files not yet seen by inode, by destination.
    pending: Bounded<Vec<String>, (Protected, String)>,
    /// Folder clones of folders holding protected files: destination and
    /// source. A file under the destination is protected if the file at the
    /// same place under the source is.
    pending_folders: Bounded<Vec<String>, String>,
    /// Files that run code later at a fixed place in a home (`persist`),
    /// with that place, noted by the start-up scan only and never
    /// forgotten. Kept apart from the credentials: such a file is written
    /// under R-013, never refused to a reader.
    planted: std::collections::HashMap<(u64, u64), String>,
    /// SSH agents' sockets an agent was seen binding after the start-up
    /// scan, by inode, with the path each was bound at: those made outside
    /// any session apart from those made in one, so that a session making
    /// many cannot crowd the developer's out, as `outside::Servers` keeps
    /// multiplexers' sockets. Each is forgotten as the least recently made,
    /// never when its maker ends: `ssh-agent` binds its socket and then
    /// forks, leaving the listening to the child, so the maker ends at once
    /// (OpenSSH's ssh-agent.c, github.com/openssh/openssh-portable). Those
    /// made in sessions are kept with their root session, each root session
    /// holding at most [`AGENT_SOCKETS_PER_SESSION`].
    agents: Bounded<(u64, u64), AgentAt>,
    session_agents: Bounded<(u64, u64), (AgentAt, String)>,
    /// The same, for a socket whose inode was not read when it was bound:
    /// by its place ([`place`]), with the path it was bound at.
    agents_expected: Bounded<Vec<String>, String>,
    session_expected: Bounded<Vec<String>, (String, String)>,
    /// The places of the SSH agents' sockets noted before `pin_noted`, as
    /// the start-up scan found them listening, for the checks by path.
    pinned_agents: Vec<Vec<String>>,
    /// The decoys Guard planted (`canary`, R-030), by their path and by
    /// their file at planting, so a link or rename made before is still
    /// known. Replaced whole whenever the register is read again.
    canaries: Vec<canary::Watched>,
    canaries_by_inode: std::collections::HashMap<(u64, u64), usize>,
    canaries_by_path: std::collections::HashMap<Vec<String>, usize>,
    /// Each decoy's own name, folded, so that an open whose last name is
    /// none of them is not looked up by path at all.
    canary_names: Vec<String>,
    /// The keys `IdentityFile` lines name (`identity`, R-002), only ever
    /// added to, so a flood of other names never pushes one out.
    identity: identity::Keys,
}

/// Where an SSH agent's socket was bound: the path as its agent gave it,
/// and its place ([`place`]), None for a path that is not absolute.
#[derive(Clone, Debug)]
struct AgentAt {
    path: String,
    place: Option<Vec<String>>,
}

impl AgentAt {
    fn new(path: &str) -> AgentAt {
        AgentAt { path: path.to_owned(), place: place(path) }
    }
}

impl Default for Index {
    fn default() -> Self {
        Index {
            pinned: std::collections::HashMap::new(),
            by_inode: Bounded::new(MAX_KNOWN),
            pending: Bounded::new(MAX_PENDING),
            pending_folders: Bounded::new(MAX_PENDING),
            planted: std::collections::HashMap::new(),
            agents: Bounded::new(MAX_AGENT_SOCKETS),
            session_agents: Bounded::new(MAX_AGENT_SOCKETS),
            agents_expected: Bounded::new(MAX_AGENT_SOCKETS),
            session_expected: Bounded::new(MAX_AGENT_SOCKETS),
            pinned_agents: Vec::new(),
            canaries: Vec::new(),
            canaries_by_inode: std::collections::HashMap::new(),
            canaries_by_path: std::collections::HashMap::new(),
            canary_names: Vec::new(),
            identity: identity::Keys::default(),
        }
    }
}

/// Add `key` to a part made in sessions as `root`'s, first forgetting the
/// least recently made of `root`'s own if it holds its share already
/// ([`AGENT_SOCKETS_PER_SESSION`]), so one session's many forget only its
/// own. Kept already, it is made the most recent.
fn note_for_session<K: std::hash::Hash + Eq + Clone, V>(kept: &mut Bounded<K, V>, key: K, value: V, root: &str, root_of: impl Fn(&V) -> &str) {
    if kept.contains(&key) {
        kept.touch(&key);
        return;
    }
    if kept.values().filter(|v| root_of(v) == root).count() >= AGENT_SOCKETS_PER_SESSION
        && let Some(old) = kept.oldest(|v| root_of(v) == root)
    {
        kept.remove(&old);
    }
    kept.insert(key, value);
}

impl Index {
    /// Note that the file `(dev, ino)` is protected, first seen at `path`.
    /// The first sighting is kept, and made the most recent.
    pub fn note(&mut self, dev: u64, ino: u64, p: Protected, path: &str) {
        let key = (dev, ino);
        if self.pinned.contains_key(&key) {
            return;
        }
        if self.by_inode.contains(&key) {
            self.by_inode.touch(&key);
        } else {
            self.by_inode.insert(key, (p, path.to_owned()));
        }
    }

    /// Keep every file noted so far for as long as `guardd` runs. Called
    /// once, after the start-up scan, whose budget keeps this well under
    /// `MAX_KNOWN`.
    pub fn pin_noted(&mut self) {
        let keys: Vec<(u64, u64)> = self.by_inode.map.keys().copied().collect();
        for key in keys {
            if let Some(entry) = self.by_inode.remove(&key) {
                if entry.0 == AGENT_SOCKET
                    && let Some(at) = place(&entry.1)
                {
                    self.pinned_agents.push(at);
                }
                self.pinned.insert(key, entry);
            }
        }
    }

    /// The protection and first path of `(dev, ino)`, if it is noted: for
    /// an SSH agent's socket known by its maker, the path it was bound at.
    pub fn lookup(&self, dev: u64, ino: u64) -> Option<(Protected, &str)> {
        let key = (dev, ino);
        let noted = self.pinned.get(&key).or_else(|| self.by_inode.get(&key)).map(|(p, path)| (*p, path.as_str()));
        // A key an `IdentityFile` line names stays one whatever its name now
        // says, so that a rename to a lesser credential's uncovers nothing.
        if let Some((p, _)) = noted
            && grant::never_applied(p).is_none()
            && let Some(at) = self.identity.of_file(key)
        {
            return Some((SSH, at));
        }
        noted
            .or_else(|| {
                let bound = self.agents.get(&key).or_else(|| self.session_agents.get(&key).map(|(at, _)| at))?;
                Some((AGENT_SOCKET, bound.path.as_str()))
            })
            .or_else(|| self.identity.of_file(key).map(|at| (SSH, at)))
    }

    /// Note that `(dev, ino)` is an SSH agent's socket, bound at `path` by an
    /// agent in the root session `session`, or outside any (R-007). Wherever
    /// it is, it is then judged as an agent socket by inode, whoever made it:
    /// a session's own agent's socket is refused to that session too, as one
    /// at a path [`agent_socket`] knows always was. Noted already, it is
    /// kept, and made the most recent. One root session's are bounded apart
    /// from every other's ([`AGENT_SOCKETS_PER_SESSION`]).
    pub fn note_agent_socket(&mut self, dev: u64, ino: u64, path: &str, session: Option<&str>) {
        let key = (dev, ino);
        if self.pinned.contains_key(&key) {
            return;
        }
        match session {
            None if self.agents.contains(&key) => self.agents.touch(&key),
            None => self.agents.insert(key, AgentAt::new(path)),
            Some(root) => note_for_session(&mut self.session_agents, key, (AgentAt::new(path), root.to_owned()), root, |(_, r)| r),
        }
    }

    /// Expect an SSH agent's socket at `path`, bound by an agent in the root
    /// session `session` or outside any, whose inode could not be read when
    /// it was bound: until it is seen by inode, at its first connect,
    /// link, rename or unlink at that place, the socket there is taken for an
    /// agent's, the strict answer, and then known by inode as made by the
    /// same. Kept apart from expected clones, and by whose it is as sockets
    /// known by inode are, so no one else's expectations push it out. A path
    /// that is not absolute is not expected.
    pub fn expect_agent_socket(&mut self, path: &str, session: Option<&str>) {
        let Some(key) = place(path) else {
            return;
        };
        match session {
            None => self.agents_expected.insert(key, path.to_owned()),
            Some(root) => note_for_session(&mut self.session_expected, key, (path.to_owned(), root.to_owned()), root, |(_, r)| r),
        }
    }

    /// Whether `path` is where an SSH agent's socket known outside any
    /// session was bound, or is expected: one the start-up scan found
    /// listening, one an agent outside any session was seen binding, or one
    /// such an agent bound whose inode was not read. A session may not bind
    /// a socket there, as it may not at a path [`agent_socket`] knows.
    pub fn agent_bound_at(&self, path: &str) -> bool {
        let Some(spot) = place(path) else {
            return false;
        };
        self.pinned_agents.contains(&spot)
            || self.agents_expected.contains(&spot)
            || self.agents.values().any(|at| at.place.as_ref() == Some(&spot))
    }

    /// Whether the folder `dir` holds, at any depth, an SSH agent's socket
    /// known by who made it, or expected, whoever made it: a session
    /// renaming it would move the socket to a path no rule names, and could
    /// then listen in its place. Each socket at the place it was bound, so a
    /// socket the developer has since moved is judged where it was.
    pub fn holds_agent_socket(&self, dir: &str) -> bool {
        let Some(f) = place(dir) else {
            return false;
        };
        let inside = |p: &[String]| p.len() > f.len() && p[..f.len()] == f[..];
        self.pinned_agents.iter().any(|p| inside(p))
            || self.agents_expected.keys().any(|p| inside(p))
            || self.session_expected.keys().any(|p| inside(p))
            || self.agents.values().any(|at| at.place.as_deref().is_some_and(inside))
            || self.session_agents.values().any(|(at, _)| at.place.as_deref().is_some_and(inside))
    }

    /// Expect a clone of the protected file first seen at `source_at` to
    /// appear at `destination`.
    pub fn expect_clone(&mut self, destination: &str, p: Protected, source_at: &str) {
        if let Some(key) = normalise(destination) {
            self.pending.insert(key, (p, source_at.to_owned()));
        }
    }

    /// Expect a clone of the folder `source` to appear at `destination`.
    pub fn expect_folder_clone(&mut self, destination: &str, source: &str) {
        if let Some(key) = normalise(destination) {
            self.pending_folders.insert(key, source.to_owned());
        }
    }

    /// The file `(dev, ino)` at `path` is known: by inode, or else as a key
    /// an `IdentityFile` line names, by its path, or as an expected clone,
    /// which is then noted by inode and no longer pending, or as an expected
    /// SSH agent's socket, which is then noted by inode in the part its
    /// maker's are kept in. Returns its protection and the protected path it
    /// stands for.
    pub fn recognise(&mut self, dev: u64, ino: u64, path: &str) -> Option<(Protected, String)> {
        if let Some((p, at)) = self.lookup(dev, ino) {
            return Some((p, at.to_owned()));
        }
        if let Some(at) = self.identity.at(path) {
            return Some((SSH, at.to_owned()));
        }
        let key = normalise(path)?;
        let found = match self.pending.remove(&key) {
            Some(hit) => Some(hit),
            // Each folder above the file, looked up by its path, nearest first.
            None => (1..key.len()).rev().find_map(|n| {
                let source = self.pending_folders.get(&key[..n])?;
                let original = format!("{}/{}", source.trim_end_matches('/'), key[n..].join("/"));
                protected(&original).map(|p| (p, original))
            }),
        };
        if let Some((p, at)) = found {
            self.note(dev, ino, p, &at);
            return Some((p, at));
        }
        let spot = place(path)?;
        let (at, session) = match self.agents_expected.remove(&spot) {
            Some(at) => (at, None),
            None => {
                let (at, root) = self.session_expected.remove(&spot)?;
                (at, Some(root))
            }
        };
        self.note_agent_socket(dev, ino, &at, session.as_deref());
        Some((AGENT_SOCKET, at))
    }

    /// The clone at `destination` now has an inode: note it, and stop
    /// expecting it by path.
    pub fn settle(&mut self, destination: &str, dev: u64, ino: u64) {
        if let Some(key) = normalise(destination)
            && let Some((p, at)) = self.pending.remove(&key)
        {
            self.note(dev, ino, p, &at);
        }
    }

    /// Note that `(dev, ino)` is the file that runs code later at `path`, a
    /// fixed place such as a shell profile. The first place noted is kept.
    pub fn note_planted(&mut self, dev: u64, ino: u64, path: &str) {
        self.planted.entry((dev, ino)).or_insert_with(|| path.to_owned());
    }

    /// The place of the file that runs code later that `(dev, ino)` is, if
    /// noted, so a write reaching it under another name is judged as a
    /// write there.
    pub fn planted_at(&self, dev: u64, ino: u64) -> Option<&str> {
        self.planted.get(&(dev, ino)).map(String::as_str)
    }

    /// Clones, and SSH agents' sockets, still expected by path.
    pub fn pending(&self) -> usize {
        self.pending.len() + self.pending_folders.len() + self.agents_expected.len() + self.session_expected.len()
    }

    pub fn len(&self) -> usize {
        self.pinned.len() + self.by_inode.len() + self.agents.len() + self.session_agents.len()
    }

    /// Watch `decoys` from now on, in place of those watched before
    /// (`canary::Register::watched`).
    pub fn set_canaries(&mut self, decoys: Vec<canary::Watched>) {
        self.canaries_by_inode = decoys.iter().enumerate().map(|(i, w)| ((w.dev, w.ino), i)).collect();
        self.canaries_by_path = decoys.iter().enumerate().filter_map(|(i, w)| Some((normalise(&w.path)?, i))).collect();
        self.canary_names = decoys.iter().filter_map(|w| w.path.rsplit('/').next().map(model::name::fold)).collect();
        self.canaries = decoys;
    }

    /// The decoy that the file `(dev, ino)` at `path` is, if any: by the
    /// file it was at planting, whatever it is called now, or by its path.
    /// Made on every open, so with no decoy it looks at nothing, and a path
    /// is folded whole only when its last name is a decoy's.
    pub fn canary(&self, dev: u64, ino: u64, path: &str) -> Option<&canary::Watched> {
        if self.canaries.is_empty() {
            return None;
        }
        if let Some(at) = self.canaries_by_inode.get(&(dev, ino)) {
            return self.canaries.get(*at);
        }
        let last = path.rsplit('/').next()?;
        let named = match last.is_ascii() {
            true => self.canary_names.iter().any(|n| n.eq_ignore_ascii_case(last)),
            false => self.canary_names.contains(&model::name::fold(last)),
        };
        if !named {
            return None;
        }
        self.canaries.get(*self.canaries_by_path.get(&normalise(path)?)?)
    }

    /// A watched decoy inside the folder `dir`, at any depth, if one is:
    /// a folder cloned, renamed or exchanged whole carries it. A prefix test on
    /// folded components, over at most a register's entries.
    pub fn canary_under(&self, dir: &str) -> Option<&canary::Watched> {
        if self.canaries.is_empty() {
            return None;
        }
        let d = normalise(dir)?;
        let inside = |w: &&canary::Watched| normalise(&w.path).is_some_and(|p| p.len() > d.len() && p[..d.len()] == d[..]);
        // A decoy before a marker, so the touch is told as a decoy's.
        self.canaries.iter().filter(|w| w.kind.is_decoy()).find(inside).or_else(|| self.canaries.iter().find(inside))
    }

    /// How many decoys are watched.
    pub fn canaries(&self) -> usize {
        self.canaries.len()
    }

    /// Know the key an `IdentityFile` line names at `path`, the file it is
    /// now if it is one, and the folders between it and `home`, its
    /// account's, as an SSH private key (R-002), for as long as the daemon
    /// runs ([`identity::Keys::add`]). Whether anything was new.
    pub fn add_identity_key(&mut self, path: &str, file: Option<(u64, u64)>, home: &str) -> bool {
        self.identity.add(path, file, home)
    }

    /// Know such a key, known already at `path`, by its real path `real`
    /// too, and the real folders between that and `home`, its account's
    /// real home ([`identity::Keys::add_real`]).
    pub fn add_identity_real(&mut self, path: &str, real: &str, home: &str) -> bool {
        self.identity.add_real(path, real, home)
    }

    /// [`Index::add_identity_key`] against the account's open pool where
    /// `open`, for a key named only in configuration a session may write
    /// ([`identity::Keys::add_from`]).
    pub fn add_identity_key_from(&mut self, path: &str, file: Option<(u64, u64)>, home: &str, open: bool) -> bool {
        self.identity.add_from(path, file, home, open)
    }

    /// The homes of the accounts that can hold no more such keys named only
    /// in configuration a session may write.
    pub fn identity_open_full(&self) -> Vec<String> {
        self.identity.open_full()
    }

    /// Whether the key at `path`, and its file `file` if it is one, are
    /// known already.
    pub fn identity_known(&self, path: &str, file: Option<(u64, u64)>) -> bool {
        self.identity.at(path).is_some() && file.is_none_or(|id| self.identity.of_file(id).is_some())
    }

    /// Whether `path` is a key an `IdentityFile` line names, by its path.
    pub fn identity_key(&self, path: &str) -> bool {
        self.identity.at(path).is_some()
    }

    /// Whether the folder `dir` lies between such a key and its home, so
    /// that a session may not move it.
    pub fn holds_identity_key(&self, dir: &str) -> bool {
        self.identity.holds(dir)
    }

    /// Each such key inside the folder `dir`: its path below `dir` and its
    /// own path, for a clone of the folder.
    pub fn identity_keys_below(&self, dir: &str) -> Vec<(String, String)> {
        self.identity.below(dir)
    }

    /// Such keys known by path, and files known.
    pub fn identity_counts(&self) -> (usize, usize) {
        self.identity.counts()
    }

    /// The homes of the accounts that can hold no more such keys.
    pub fn identity_full(&self) -> Vec<String> {
        self.identity.full()
    }

    /// The homes of the accounts that can hold no more such keys not made
    /// yet.
    pub fn identity_absent_full(&self) -> Vec<String> {
        self.identity.absent_full()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Names in `~/.ssh` that hold no secret. Everything else there is treated
/// as a private key, because keys can have any name. `allowed_signers` lists
/// public keys, which `git verify-commit` reads to check SSH signatures.
const SSH_PUBLIC: [&str; 6] =
    ["known_hosts", "known_hosts.old", "config", "authorized_keys", "authorized_keys2", "allowed_signers"];

/// Whether `name` is one OpenSSH writes a new `known_hosts` under before it
/// renames it into place: `known_hosts.` and ten letters or digits for
/// `ssh-keygen -R` and `-H` (`do_known_hosts` in `ssh-keygen.c`), eleven for
/// `ssh`'s own refresh (`hostfile_replace_entries` in `hostfile.c`), as
/// `mkstemp` picks them.
fn new_known_hosts(name: &str) -> bool {
    name.strip_prefix("known_hosts.").is_some_and(|r| matches!(r.len(), 10 | 11) && r.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Whether a hard link from `source` to `destination` is the one OpenSSH keeps
/// the old `known_hosts` by before it puts a new one in its place: the same
/// home's `~/.ssh/known_hosts` at `~/.ssh/known_hosts.old`. No program renews a
/// credential by writing at that name, which is why a link in a credential's
/// folder is refused ([`decide_link_in`]), and it leads to nothing but a file a
/// session may write by its own name.
pub fn keeps_known_hosts(source: &str, destination: &str) -> bool {
    let ends = (normalise(source), normalise(destination));
    let (Some(from), Some(to)) = ends else { return false };
    let refs: Vec<&str> = from.iter().map(String::as_str).collect();
    matches!(below_home(RULES, &refs), Some([".ssh", "known_hosts"])) && to.split_last().is_some_and(|(name, dir)| name == "known_hosts.old" && *dir == from[..from.len() - 1])
}

/// The cookie, login and web data stores in a Chromium-family profile.
const CHROMIUM_STORES: [&str; 8] = [
    "cookies",
    "cookies-journal",
    "login data",
    "login data-journal",
    // The account store (Chromium's `password_manager_constants.cc`).
    "login data for account",
    "login data for account-journal",
    "web data",
    "web data-journal",
];
const FIREFOX_STORES: [&str; 5] = ["cookies.sqlite", "cookies.sqlite-wal", "logins.json", "key4.db", "key3.db"];

/// Wallet extensions' IDs, which name their storage in a Chromium-family
/// profile. Each is the ID in the extension's Chrome Web Store listing
/// (`chromewebstore.google.com/detail/<name>/<id>`), checked there under the
/// publisher named beside it, and for Phantom and Keplr also linked from
/// the vendor's own download page.
const WALLET_EXTENSIONS: [&str; 6] = [
    // MetaMask: Consensys Software Inc.
    "nkbihfbeogaeaoehlefnkodbefgpgknn",
    // Phantom: phantom.com, and phantom.com/download.
    "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    // Coinbase Wallet: Toshi Holdings Pte. Ltd.
    "hnfanknocfeofbddgcijnmhnfnkdnaad",
    // Trust Wallet: DApps Platform Software Services Ltd.
    "egjidjbpglichdcondbcbdnbeeppgdph",
    // Rabby: rabby.io.
    "acmacodkjbdgmoleebolmdjonilkdbch",
    // Keplr: KPLR Pte Ltd, and keplr.app/download.
    "dmkamcknogkgcdfhhbddcghachkejeap",
];

/// How Firefox names an extension's folder in a profile's
/// `storage/default`. Each extension's UUID is drawn at random for each
/// profile (Mozilla's Extension.sys.mjs), so a wallet's cannot be told from
/// another extension's, and every extension's storage is refused to
/// sessions. The layout under the profile is unverified.
pub const FIREFOX_EXTENSION_PREFIX: &str = "moz-extension+++";

/// The R-019 store that `rest`, a path below a home folder in lower case,
/// lies in or is: how many of its components name the store's folder, and
/// its protection. Every file inside a store's folder, at any depth, is
/// protected. Sources, and what is unverified, beside each.
fn r019_store(rest: &[&str]) -> Option<(usize, Protected)> {
    if let Some(n) = gecko_extension_store(rest) {
        return Some((n, EXTENSION_STORE));
    }
    Some(match rest {
        // Electrum's FAQ.
        [".electrum", "wallets", ..] => (2, WALLET),
        // Bitcoin Core's doc/files.md, its Linux folder: its wallets, and
        // one level down, those of testnet, signet and regtest.
        [".bitcoin", "wallets", ..] => (2, WALLET),
        [".bitcoin", _, "wallets", ..] => (3, WALLET),
        // Sparrow's README: its wallets, and one level down, those of its
        // other networks.
        [".sparrow", "wallets", ..] => (2, WALLET),
        [".sparrow", _, "wallets", ..] => (3, WALLET),
        [".local", "share", "sparrow", "wallets", ..] => (4, WALLET),
        [".local", "share", "sparrow", _, "wallets", ..] => (5, WALLET),
        // Feather's documentation of its paths, which Monero's own wallet
        // shares (unverified from Monero).
        ["monero", "wallets", ..] => (2, WALLET),
        // KeePassXC's local settings on Linux, which list the recent
        // databases (its Config.cpp, read in part).
        [".local", "state", "keepassxc", ..] => (3, PASSWORD_STORE),
        // GnuPG's private keys, one file for each in the folder gpg-agent
        // keeps them in (GnuPG's agent configuration page), and `pass`'s
        // store, whatever is below it (`pass`'s own documentation).
        [".gnupg", "private-keys-v1.d", ..] => (2, PASSWORD_STORE),
        [".password-store", ..] => (1, PASSWORD_STORE),
        // passage's README: its store, and the age keys that open it.
        [".passage", ..] => (1, PASSWORD_STORE),
        // lpass's config.c: the vault, the session and its key.
        [".lpass", ..] => (1, PASSWORD_STORE),
        [".local", "share", "lpass", ..] => (3, PASSWORD_STORE),
        // gopass's docs/config.md; where it keeps its age keys is unverified.
        [".local", "share", "gopass", "stores", ..] => (4, PASSWORD_STORE),
        [".config", "gopass", "age", ..] => (3, PASSWORD_STORE),
        [".config", app @ ..] => {
            let (n, p) = config_store(app)?;
            (1 + n, p)
        }
        // The Wasabi documentation.
        [".walletwasabi", "client", "wallets", ..] => (3, WALLET),
        // Enpass's website build: an Enpass team forum post.
        ["documents", "enpass", ..] => (2, PASSWORD_STORE),
        // Bitwarden's App Store build: Bitwarden's data storage help page.
        ["library", "containers", "com.bitwarden.desktop", "data", "library", "application support", "bitwarden", ..] => {
            (7, PASSWORD_STORE)
        }
        // Enpass's App Store build: an Enpass team forum post.
        ["library", "containers", "in.sinew.enpass-desktop", "data", "documents", ..] => (5, PASSWORD_STORE),
        // 1Password 8, holding `1password.sqlite`. The group container is
        // 1Password's own (its SSH agent's socket is documented in it,
        // 1password.dev/ssh/agent/compatibility); the folder inside it and
        // the file's name are unverified, from search snippets of its
        // staff's forum posts only.
        ["library", "group containers", "2bua8c4s2c.com.1password", "library", "application support", "1password", "data", ..] => {
            (7, PASSWORD_STORE)
        }
        ["library", "application support", app @ ..] => {
            let (n, p) = app_support_store(app)?;
            (2 + n, p)
        }
        _ => return None,
    })
}

/// [`r019_store`] for a path below `~/Library/Application Support`.
fn app_support_store(app: &[&str]) -> Option<(usize, Protected)> {
    Some(match app {
        // Bitcoin Core's doc/files.md: its wallets, and one level down,
        // those of testnet, signet and regtest.
        ["bitcoin", "wallets", ..] => (2, WALLET),
        ["bitcoin", _, "wallets", ..] => (3, WALLET),
        // Atomic Wallet's support page names the folder. Ledger Live:
        // Censys's write-up of Odyssey and a third party; which file holds
        // the secret is unverified.
        ["atomic", ..] | ["ledger live", ..] => (1, WALLET),
        // Exodus: Objective-See's write-up, unverified from the vendor.
        // Trezor Suite: Censys's write-up, unverified from the vendor.
        ["exodus", "exodus.wallet", ..] | ["@trezor", "suite-desktop", ..] => (2, WALLET),
        // Bitwarden's data storage help page: its app's and its command-line
        // tool's.
        ["bitwarden" | "bitwarden cli", ..] => (1, PASSWORD_STORE),
        [gecko, "profiles", _, "storage", "default", name, ..] if MACOS_GECKO.contains(gecko) && name.starts_with(FIREFOX_EXTENSION_PREFIX) => {
            (6, EXTENSION_STORE)
        }
        _ => {
            let root = MACOS_CHROMIUM.iter().find(|root| app.len() > root.len() && app[..root.len()] == ***root)?;
            (root.len() + wallet_extension(&app[root.len()..])?, WALLET)
        }
    })
}

/// [`r019_store`] for a path below `~/.config`, as Linux keeps them: the
/// desktop wallets macOS keeps in `~/Library/Application Support`, in the
/// same folders below `~/.config` (unverified from their vendors), and a
/// wallet extension's storage below a Chromium browser's user data folder.
fn config_store(app: &[&str]) -> Option<(usize, Protected)> {
    Some(match app {
        ["atomic", ..] | ["ledger live", ..] => (1, WALLET),
        ["exodus", "exodus.wallet", ..] | ["@trezor", "suite-desktop", ..] => (2, WALLET),
        // Bitwarden's data storage help page; 1Password 8's (unverified).
        ["bitwarden", ..] | ["1password", ..] => (1, PASSWORD_STORE),
        // The Bitwarden command-line tool's data, `data.json` in its
        // `Bitwarden CLI` folder (Bitwarden's data storage help page).
        ["bitwarden cli", ..] => (1, PASSWORD_STORE),
        _ => {
            let root = browsers::linux_chromium_root(app)?;
            (root + wallet_extension(&app[root..])?, WALLET)
        }
    })
}

/// How many of `rest`'s components, a path below a Linux home, name an
/// extension's storage in a Gecko browser's profile there
/// (`PROFILE/storage/default/moz-extension+++…`), as on macOS
/// ([`FIREFOX_EXTENSION_PREFIX`]).
fn gecko_extension_store(rest: &[&str]) -> Option<usize> {
    let n = browsers::LINUX_GECKO_PROFILES.iter().find(|p| rest.len() > p.len() && rest[..p.len()] == ***p)?.len();
    match &rest[n..] {
        [_, "storage", "default", name, ..] if name.starts_with(FIREFOX_EXTENSION_PREFIX) => Some(n + 4),
        _ => None,
    }
}

/// Whether `rest`, a path below a home, is a folder that leads to a wallet
/// extension's storage on Linux, below `~/.config` or in a Gecko profile:
/// Brave's maker's folder, a Chromium user data folder, a folder directly
/// in one, as a profile is, and the folders of extension and IndexedDB
/// storage in either; a Gecko browser's folders of profiles, each profile
/// and its `storage` and `storage/default`, and `~/.mozilla` above
/// Firefox's. No other folder there, so the walk of a home enters few.
fn leads_to_extension_store(rest: &[&str]) -> Option<Protected> {
    if let [".config", app @ ..] = rest {
        if app == ["bravesoftware"] {
            return Some(WALLET);
        }
        let root = browsers::linux_chromium_root(app)?;
        return match &app[root..] {
            [] | [_] | [_, "local extension settings" | "indexeddb"] => Some(WALLET),
            _ => None,
        };
    }
    if rest == [".mozilla"] {
        return Some(EXTENSION_STORE);
    }
    let n = browsers::LINUX_GECKO_PROFILES.iter().find(|p| rest.len() >= p.len() && rest[..p.len()] == ***p)?.len();
    matches!(&rest[n..], [] | [_] | [_, "storage"] | [_, "storage", "default"]).then_some(EXTENSION_STORE)
}

/// How many of `inner`'s components, below a Chromium-family root, name a
/// wallet extension's storage: `Local Extension Settings/<id>`, or a folder
/// in `IndexedDB` named for the extension, whose exact naming
/// (`chrome-extension_<id>_0.indexeddb.leveldb`) is unverified, so it is
/// matched by the ID. Each lies in a profile folder (`Default`, `Profile
/// 1`) or, as Opera may keep them, at the root itself (unverified).
fn wallet_extension(inner: &[&str]) -> Option<usize> {
    let store = |at: usize| match inner.get(at..at + 2)? {
        ["local extension settings", id] if WALLET_EXTENSIONS.contains(id) => Some(at + 2),
        ["indexeddb", name] if names_wallet_extension(name) => Some(at + 2),
        _ => None,
    };
    store(0).or_else(|| store(1))
}

/// Whether a folder's name holds `chrome-extension_` and then a wallet
/// extension's ID.
fn names_wallet_extension(name: &str) -> bool {
    const PREFIX: &str = "chrome-extension_";
    name.match_indices(PREFIX)
        .any(|(i, _)| name.get(i + PREFIX.len()..i + PREFIX.len() + 32).is_some_and(|id| WALLET_EXTENSIONS.contains(&id)))
}

/// An R-019 file below a home folder (`rest`, in lower case): one in a
/// store's folder, or one of these. KeePassXC's databases, `*.kdbx` and the
/// older `*.kdb`, anywhere in the home folder, since it has no default
/// place for them (KeePassXC's Config.cpp); and its two settings files,
/// which list the recent databases: `Config::defaultConfigFiles` in
/// KeePassXC's `src/core/Config.cpp` puts them, on macOS, in Qt's
/// application data and cache locations, which Qt's QStandardPaths
/// documentation gives as `~/Library/Application Support/<app>` and
/// `~/Library/Caches/<app>`, with the application named `KeePassXC` in its
/// `src/main.cpp` (derived from the source, not seen on a Mac). Bitcoin
/// Core's own wallet in its folder
/// (doc/files.md).
fn r019_file(rest: &[&str]) -> Option<Protected> {
    if let Some(p) = password_database(rest) {
        return Some(p);
    }
    match rest {
        ["library", "application support", "bitcoin", "wallet.dat" | "wallet.dat-journal"] => Some(WALLET),
        [".bitcoin", "wallet.dat" | "wallet.dat-journal"] => Some(WALLET),
        ["library", "application support" | "caches", "keepassxc", "keepassxc.ini"] => Some(PASSWORD_STORE),
        [".config", "keepassxc", "keepassxc.ini"] => Some(PASSWORD_STORE),
        // GnuPG's legacy secret keyring, which GnuPG before 2.1 used.
        [".gnupg", "secring.gpg"] => Some(PASSWORD_STORE),
        _ => r019_store(rest).filter(|(n, _)| rest.len() > *n).map(|(_, p)| p),
    }
}

/// A KeePassXC database, `*.kdbx` or the older `*.kdb`, anywhere below a
/// home folder (`rest`, in lower case), on either platform (R-019).
fn password_database(rest: &[&str]) -> Option<Protected> {
    match rest {
        [.., name] if name.ends_with(".kdbx") || name.ends_with(".kdb") => Some(PASSWORD_STORE),
        _ => None,
    }
}

/// An R-019 folder that holds protected files itself: a store's folder or
/// one inside it, Bitcoin Core's folder and KeePassXC's two.
fn r019_credential_folder(rest: &[&str]) -> Option<Protected> {
    match rest {
        ["library", "application support", "bitcoin"] | [".bitcoin"] => Some(WALLET),
        ["library", "application support" | "caches", "keepassxc"] | [".config", "keepassxc"] => Some(PASSWORD_STORE),
        _ => r019_store(rest).map(|(_, p)| p),
    }
}

/// An R-019 folder that holds protected files, further down too: a
/// credential folder ([`r019_credential_folder`]), or one between it and
/// the folders R-006 already names. `~/Documents` is R-006's own, and
/// `~/Library/Caches`, which holds only KeePassXC's list of recent
/// databases, is left movable.
fn r019_holds(rest: &[&str]) -> Option<Protected> {
    match rest {
        [".electrum"] | [".walletwasabi"] | [".walletwasabi", "client"] => Some(WALLET),
        ["library", "application support", "bitcoin", _] | ["library", "application support", "exodus" | "@trezor"] => Some(WALLET),
        // Bitcoin Core's network folders by name, so the walk of a home
        // passes over its blocks and chain state.
        [".bitcoin", "testnet3" | "signet" | "regtest"] | [".config", "exodus" | "@trezor"] => Some(WALLET),
        [".sparrow"] | [".sparrow", _] | [".local", "share", "sparrow"] | [".local", "share", "sparrow", _] | ["monero"] => Some(WALLET),
        [".local", "state"] => Some(PASSWORD_STORE),
        // GnuPG's folder, above its private keys and holding the legacy
        // secret keyring; a store's git history is named by its path but
        // not walked, since it holds thousands of folders and
        // only older copies of what is in the store.
        [".gnupg"] => Some(PASSWORD_STORE),
        [".password-store", ".git", ..] | [".passage", "store", ".git", ..] | [".local", "share", "gopass", "stores", _, ".git", ..] => None,
        [".local", "share", "gopass"] | [".config", "gopass"] => Some(PASSWORD_STORE),
        ["library", "containers", "com.bitwarden.desktop" | "in.sinew.enpass-desktop", ..] => Some(PASSWORD_STORE),
        ["library", "group containers", "2bua8c4s2c.com.1password", "library"]
        | ["library", "group containers", "2bua8c4s2c.com.1password", "library", "application support"]
        | ["library", "group containers", "2bua8c4s2c.com.1password", "library", "application support", "1password"] => {
            Some(PASSWORD_STORE)
        }
        _ => leads_to_extension_store(rest).or_else(|| r019_credential_folder(rest)),
    }
}

/// Whether `path`, as Endpoint Security reports it, is a protected file.
///
/// Two normalisations make the match hold however the file was named. The
/// default APFS volume is case-insensitive, so `~/.AWS/Credentials` opens
/// the same file as `~/.aws/credentials` and the path may arrive in either
/// case: components are compared in lower case ([`normalise`]). And `.`, `..` and
/// repeated slashes are resolved before matching. A file reached by another
/// name through a hard link, clone or rename is [`Index`]'s.
///
/// The homes and folders are the host's ([`RULES`]).
pub fn protected(path: &str) -> Option<Protected> {
    protected_on(RULES, path)
}

/// [`protected`] for a file that was there before the daemon, or known by its
/// inode as at `path`: one under a name that only a new `known_hosts` has is
/// then a private key, as any other in `~/.ssh` is, since no program is
/// writing it now.
pub fn protected_file(path: &str) -> Option<Protected> {
    protected_file_on(RULES, path)
}

/// [`protected_file`] with the homes and folders of `platform`.
pub fn protected_file_on(platform: Platform, path: &str) -> Option<Protected> {
    protected_on(platform, path).or_else(|| left_known_hosts(platform, path))
}

/// What [`protected_file`] adds to [`protected`].
pub fn left_known_hosts(platform: Platform, path: &str) -> Option<Protected> {
    let parts = normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    matches!(below_home(platform, &all)?, [".ssh", name] if new_known_hosts(name)).then_some(SSH)
}

/// [`protected`] with the homes and folders of `platform`. On Linux a path
/// is matched with case folded too, though its file systems mostly tell
/// case apart: another spelling there names another file, so folding only
/// ever protects more.
pub fn protected_on(platform: Platform, path: &str) -> Option<Protected> {
    let parts = normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    if let Some(p) = system_protected_on(platform, &all) {
        return Some(p);
    }
    // The rest apply under any home folder ([`below_home`]).
    let rest = below_home(platform, &all)?;
    if platform.macos_only(rest) || platform.linux_only(rest) {
        return password_database(rest);
    }
    // The folder of a store that sorts its passwords into others, itself, on
    // macOS, where a folder's open is judged: so that a search of a home is
    // one refusal at each store and not one for every folder in it.
    if platform == Platform::MacOs && matches!(rest, [".password-store" | ".passage"] | [".local", "share", "gopass", "stores"]) {
        return Some(PASSWORD_STORE);
    }
    if let Some(p) = r019_file(rest) {
        return Some(p);
    }
    if browsers::linux_store(rest) {
        return Some(BROWSER);
    }
    if let Some(p) = apps::file(platform, rest) {
        return Some(p);
    }
    if let Some(p) = logins::file(rest) {
        return Some(p);
    }
    if let Some(p) = records::mail_on(platform, rest) {
        return Some(p);
    }
    match rest {
        // Amazon Q's settings, which name its tool servers and their keys.
        [".aws", "amazonq", _, ..] => Some(KIRO_LOGIN),
        // Everything else under ~/.aws: credentials, config, and the SSO and
        // CLI token caches, which hold credentials too.
        [".aws", _, ..] => Some(AWS),
        [".ssh", inner @ ..] if !inner.is_empty() => {
            let name = inner[inner.len() - 1];
            // ~/.ssh/agent holds ssh-agent's sockets, which are connected
            // to, not read (`agent_socket`).
            let public = name.ends_with(".pub")
                || (inner.len() == 1 && (SSH_PUBLIC.contains(&name) || new_known_hosts(name)))
                || inner[0] == "config.d"
                || inner[0] == "agent";
            (!public).then_some(SSH)
        }
        [".npmrc"] => Some(NPMRC),
        [".config", "gh", "hosts.yml"] => Some(GH_HOSTS),
        // Both of git-credential-store's files.
        [".git-credentials"] | [".config", "git", "credentials"] => Some(GIT_CREDENTIALS),
        [".netrc"] => Some(NETRC),
        [".cargo", "credentials.toml"] | [".cargo", "credentials"] | [".pypirc"] | [".gem", "credentials"] => Some(REGISTRY),
        [".codex", "auth.json"] => Some(CODEX_LOGIN),
        [".claude", ".credentials.json"] => Some(CLAUDE_LOGIN),
        // Gemini CLI's fallback store is encrypted with a key made from the
        // host and user names alone, so it is as good as plain text.
        [".gemini", "oauth_creds.json" | "gemini-credentials.json" | "mcp-oauth-tokens.json" | "a2a-oauth-tokens.json"] => {
            Some(GEMINI_LOGIN)
        }
        [".config", "github-copilot", "hosts.json" | "apps.json"] => Some(COPILOT_LOGIN),
        [".copilot", "config.json" | "providers.json"] => Some(COPILOT_CLI_LOGIN),
        [".copilot", "mcp-oauth-config" | "mcp-secrets", _, ..] => Some(COPILOT_CLI_LOGIN),
        [".local", "share", "opencode", "auth.json" | "mcp-auth.json"] => Some(OPENCODE_LOGIN),
        [".aider", "oauth-keys.env"] => Some(AIDER_LOGIN),
        [".local", "share", "kiro-cli" | "amazon-q", name] | ["library", "application support", "kiro-cli" | "amazon-q", name]
            if KIRO_FILES.contains(name) =>
        {
            Some(KIRO_LOGIN)
        }
        [".kiro", "secrets.json"] => Some(KIRO_LOGIN),
        [".cline", "data", "secrets.json"] | [".cline", "data", "settings", "providers.json" | "cline_mcp_settings.json"] => Some(CLINE_LOGIN),
        [".cline", "data", "db", name] if CLINE_FILES.contains(name) => Some(CLINE_LOGIN),
        [".openclaw", "secrets.json" | ".env"] | [".openclaw", "credentials" | "openclaw-id" | "node-openclaw-id", _, ..] => Some(OPENCLAW_LOGIN),
        [".openclaw", "state", name] if OPENCLAW_FILES.contains(name) => Some(OPENCLAW_LOGIN),
        [".openclaw", "agents", _, "agent", name] if OPENCLAW_AGENT_FILES.contains(name) => Some(OPENCLAW_LOGIN),
        [folder, _] if platform == Platform::MacOs && all[0] == "users" && broker_hand_back_folder(folder) => Some(BROKER_HAND_BACK),
        // Every name directly in ~/.kube, as kubeconfigs go by many names, but
        // kubectl's two cache folders and a lock file such as `config.lock`,
        // which holds no secret and which, refused its removal from a session,
        // could be left behind to block the developer's own kubectl. A
        // kubeconfig in a folder inside ~/.kube, or anywhere else that only
        // KUBECONFIG names, is out of scope.
        [".kube", name] if !matches!(*name, "cache" | "http-cache") && !name.ends_with(".lock") => Some(KUBE),
        // minikube's client keys, which the kubeconfig it writes names for
        // kubectl to read (minikube's localpath.go), and its cluster CA's key
        // (unverified).
        [".minikube", "client.key" | "ca.key"] | [".minikube", "profiles", _, "client.key"] => Some(KUBE),
        [".docker", "config.json"] => Some(DOCKER),
        // The Docker CLI's TLS client key (Docker's "Protect the Docker
        // daemon socket"), and Docker Machine's keys (unverified).
        [".docker", "key.pem"] | [".docker", "machine", "certs", "key.pem" | "ca-key.pem"] => Some(DOCKER),
        [".terraform.d", "credentials.tfrc.json"] => Some(TERRAFORM),
        [".config", "gcloud", name] if GCLOUD_FILES.contains(name) => Some(GCLOUD),
        [".config", "gcloud", "legacy_credentials", _, "adc.json" | ".boto"] => Some(GCLOUD),
        [".azure", name] if AZURE_FILES.contains(name) => Some(AZURE),
        // The Azure CLI's service principal secrets, whatever the extension.
        [".azure", name] if name.starts_with("service_principal_entries.") => Some(AZURE),
        // Every file directly there is a file-based keychain or a copy of
        // one: the login keychain, its safe-save copy written beside it on a
        // change, and any other `*.keychain` or `*.keychain-db`. A name
        // shaped as a UUID is the data-protection keychain's folder.
        ["library", "keychains", name] if !uuid_shaped(name) => Some(LOGIN_KEYCHAIN),
        // Everything in a folder there, where the data-protection keychain
        // lives, in a folder named by a UUID; any folder is taken as one.
        ["library", "keychains", _, _, ..] => Some(KEYCHAIN_DB),
        // A Linux desktop's keyrings: GNOME Keyring's (its
        // gkd-secret-service.c), in its older folder too, and KWallet's
        // (unverified).
        [".local", "share", "keyrings" | "kwalletd", _, ..] | [".gnome2", "keyrings", _, ..] => Some(DESKTOP_KEYRING),
        ["library", "cookies", name] if name.ends_with(".binarycookies") => Some(BROWSER),
        ["library", "containers", "com.apple.safari", "data", "library", "cookies", name]
            if name.ends_with(".binarycookies") =>
        {
            Some(BROWSER)
        }
        ["library", "application support", gecko, "profiles", _, name] if MACOS_GECKO.contains(gecko) && FIREFOX_STORES.contains(name) => {
            Some(BROWSER)
        }
        ["library", "application support", after @ ..] => {
            let name = *after.last()?;
            if !CHROMIUM_STORES.contains(&name) {
                return None;
            }
            MACOS_CHROMIUM
                .iter()
                .any(|root| after.len() > root.len() && after[..root.len()] == **root)
                .then_some(BROWSER)
        }
        _ => None,
    }
}

/// A credential file outside every home, where its system keeps it, `all`
/// being the whole path's components: [`system`]'s (R-101).
fn system_protected_on(platform: Platform, all: &[&str]) -> Option<Protected> {
    system::protected(platform, all)
}

/// Whether `name`, lower-cased, is shaped as a UUID, as the data-protection
/// keychain's folder in `~/Library/Keychains` is named.
fn uuid_shaped(name: &str) -> bool {
    name.len() == 36
        && name.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether `path`, as Endpoint Security reports it, is an SSH agent's
/// socket by where it is. Five places are known:
///
/// - launchd's socket for the `com.openssh.ssh-agent` job, which launchd
///   names `Listeners` in a folder `com.apple.launchd.*` of its own: under
///   `/private/var/run` on macOS 26 and 27, and under `/private/tmp` in
///   earlier releases;
/// - `~/.ssh/agent/*`, where OpenSSH 10.1 and later put the sockets of an
///   `ssh-agent` started without `-a` (release notes,
///   openssh.org/releasenotes.html);
/// - `ssh-*/agent.*` in a temporary folder, where earlier OpenSSH releases,
///   and `ssh-agent -T`, put them: `/private/tmp`, or the user's own under
///   `/private/var/folders`;
/// - 1Password's agent, `~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock`
///   (1password.dev/ssh/agent/compatibility);
/// - Secretive's agent, `~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh`
///   (github.com/maxgoedjen/secretive-config-instructions).
///
/// The last two are from their vendors' documentation and were not tested.
///
/// An agent socket anywhere else, such as one `ssh-agent -a` binds at a path
/// of the developer's choosing and `SSH_AUTH_SOCK` names, is known instead
/// by who made it or listens on it ([`ssh_agent_program`]): `guardd` notes
/// its inode when an SSH agent binds it, and at start for each SSH agent
/// already listening ([`Index::note_agent_socket`]), and judges a connect,
/// link or rename of it by that inode. Not recognised: a socket at another
/// path made by a program not recognised as an SSH agent, and one an agent
/// made whose binding `guardd` did not see, unless the start-up scan found
/// the agent listening on it. Nor is GnuPG's
/// `gpg-agent`'s SSH socket: it is one of several sockets that agent binds,
/// so the agent's program cannot stand for it, and the GnuPG manual's
/// example sets `SSH_AUTH_SOCK` from `gpgconf --list-dirs agent-ssh-socket`
/// rather than naming a place
/// (gnupg.org/documentation/manuals/gnupg/Agent-Examples.html).
///
/// The places are the host's ([`RULES`]).
pub fn agent_socket(path: &str) -> Option<Protected> {
    agent_socket_on(RULES, path)
}

/// [`agent_socket`] with the places of `platform`. On Linux only OpenSSH's
/// own place in each home, `~/.ssh/agent/*`, is known: launchd's, the
/// per-user temporary folders and the two agents under `~/Library` are
/// macOS's, and where an agent puts its socket outside the homes on Linux has
/// no source here yet.
pub fn agent_socket_on(platform: Platform, path: &str) -> Option<Protected> {
    let parts = normalise(path)?;
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let launchd = |dir: &str| dir.starts_with("com.apple.launchd.");
    let classic = |dir: &str, name: &str| dir.starts_with("ssh-") && name.starts_with("agent.");
    let hit = match platform {
        Platform::MacOs => match p.as_slice() {
            ["private", "var", "run", dir, "listeners"]
            | ["var", "run", dir, "listeners"]
            | ["private", "tmp", dir, "listeners"]
            | ["tmp", dir, "listeners"] => launchd(dir),
            _ if matches!(below_home(platform, &p), Some([".ssh", "agent", _])) => true,
            ["private", "tmp", dir, name] | ["tmp", dir, name] => classic(dir, name),
            ["private", "var", "folders", _, _, "t", dir, name] | ["var", "folders", _, _, "t", dir, name] => {
                classic(dir, name)
            }
            ["users", _, "library", "group containers", "2bua8c4s2c.com.1password", "t", "agent.sock"] => true,
            // The link 1Password's setup makes to that socket, which its
            // `IdentityAgent` line names
            // (developer.1password.com/docs/ssh/get-started).
            ["users", _, ".1password", "agent.sock"] => true,
            ["users", _, "library", "containers", "com.maxgoedjen.secretive.secretagent", "data", "socket.ssh"] => true,
            _ => false,
        },
        Platform::Linux => matches!(below_home(platform, &p), Some([".ssh", "agent", _])),
    };
    hit.then_some(AGENT_SOCKET)
}

/// Whether `path` is a socket launchd made for a job's `Sockets` entry
/// `Listeners` with `SecureSocketWithKey`, in a `com.apple.launchd.` folder
/// of its own, as it makes Apple's SSH agent's and Guard's two jobs' on
/// macOS. R-007 knows each by this path ([`agent_socket_on`]). The
/// places are the host's.
pub fn launchd_socket(path: &str) -> bool {
    if RULES != Platform::MacOs {
        return false;
    }
    let Some(parts) = normalise(path) else {
        return false;
    };
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    match p.as_slice() {
        ["private", "var", "run", dir, "listeners"] | ["var", "run", dir, "listeners"] | ["private", "tmp", dir, "listeners"] | ["tmp", dir, "listeners"] => {
            dir.starts_with("com.apple.launchd.")
        }
        _ => false,
    }
}

/// Apple's `ssh-agent` by its signing identifier, as `codesign -dv` reports
/// `/usr/bin/ssh-agent` on macOS 26.5: a platform binary with no team ID.
pub const SSH_AGENT_ID: &str = "com.apple.ssh-agent";

/// Apple's `ssh-agent` by its path, on the sealed system volume.
const SSH_AGENT_PATH: [&str; 3] = ["usr", "bin", "ssh-agent"];

/// Homebrew's Cellar under each of its two prefixes, in lower case. Its
/// OpenSSH formula's `ssh-agent` lies there at `openssh/VERSION/bin`, by
/// Homebrew's layout of `Cellar/FORMULA/VERSION`; that exact path is
/// unverified, as OpenSSH is not installed from Homebrew on the host.
const HOMEBREW_CELLARS: [&[&str]; 2] = [&["opt", "homebrew", "cellar"], &["usr", "local", "cellar"]];

/// Whether a program is an SSH agent, whose sockets are agent sockets
/// wherever it binds them (R-007). Apple's `ssh-agent` is known by its path,
/// or by its signing identifier on a platform binary, so that a copy
/// elsewhere is still known, as R-008 knows `launchctl`: an ad hoc
/// signature may claim the identifier, but not platform status.
///
/// Homebrew's OpenSSH build is known by its path in Homebrew's Cellar
/// alone, which is weaker: the build is ad hoc signed, so no signature
/// names it, and a copy anywhere else is not known. Being known only ever
/// adds protection, so a program wrongly taken for an agent has its own
/// sockets refused to sessions, and nothing more. 1Password's and
/// Secretive's agents are known by their sockets' paths ([`agent_socket`]).
pub fn ssh_agent_program(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    if platform && signing_id == Some(SSH_AGENT_ID) {
        return true;
    }
    let Some(parts) = normalise(path) else {
        return false;
    };
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    p == SSH_AGENT_PATH
        || HOMEBREW_CELLARS
            .iter()
            .any(|cellar| matches!(p.strip_prefix(*cellar), Some(["openssh", _, "bin", "ssh-agent"])))
}

/// The SSH agents' programs as target paths the self-protection client is
/// sent signals for, as exact paths and as prefixes: Apple's
/// `ssh-agent`, and Homebrew's OpenSSH formula's folder under each Cellar,
/// also under `/System/Volumes/Data`, where Endpoint Security may report the
/// data volume's files. Endpoint Security matches these as written, so
/// with the Cellar's own capital letter. A copy of Apple's agent elsewhere,
/// known by its signature ([`ssh_agent_program`]), is not selected by path,
/// so a signal to it is not seen.
pub fn ssh_agent_targets() -> (Vec<String>, Vec<String>) {
    let literals = vec![format!("/{}", SSH_AGENT_PATH.join("/"))];
    let prefixes = ["/opt/homebrew/Cellar/openssh/", "/usr/local/Cellar/openssh/"]
        .iter()
        .flat_map(|p| [(*p).to_owned(), format!("/System/Volumes/Data{p}")])
        .collect();
    (literals, prefixes)
}

/// Whether `path` is guarded at all: a protected file, or an agent socket.
/// The homes and places are the host's ([`guarded_on`]).
pub fn guarded(path: &str) -> Option<Protected> {
    guarded_on(RULES, path)
}

/// [`guarded`] with the homes and places of `platform`.
pub fn guarded_on(platform: Platform, path: &str) -> Option<Protected> {
    protected_on(platform, path).or_else(|| agent_socket_on(platform, path))
}

/// Whether two absolute paths name the same place once case is folded and
/// `.`, `..` and repeated slashes are resolved, as `protected` sees them.
pub fn same_path(a: &str, b: &str) -> bool {
    matches!((normalise(a), normalise(b)), (Some(x), Some(y)) if x == y)
}

/// The system whose home folders, and whose folders only one system has,
/// the path rules read: `protected`, `credential_folder` and
/// `holds_protected`, the SSH agents' sockets ([`agent_socket_on`]), and
/// `persist`'s, `bulk`'s, `reads`' and `outside`'s places, each through its
/// `_on` forms. `guarded` and the open, move and rename decisions have them
/// too, so a replay of a recorded log reads the homes of the system it was
/// recorded on, whatever the host. A place a tool keeps in the home folder,
/// such as a shell profile, is the same on both, and `persist` adds Linux's
/// own, each from its manual; a place outside the homes is the platform's
/// own. `tamper`, `mount` and `prompt` still read macOS's paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// Homes under `/Users`, with `~/Library` and the rules on it.
    MacOs,
    /// Homes under `/home`, and root's at `/root`. `~/Library` is an
    /// ordinary folder there, so its rules do not apply; every other
    /// credential path is the same on both.
    Linux,
}

impl Platform {
    /// The system this build runs on.
    pub const HOST: Platform = if cfg!(target_os = "linux") { Platform::Linux } else { Platform::MacOs };

    /// Whether `parts`, a normalised path, is the folder every home is in.
    fn homes_folder<T: AsRef<str>>(self, parts: &[T]) -> bool {
        let home = match self {
            Platform::MacOs => "users",
            Platform::Linux => "home",
        };
        matches!(parts, [only] if only.as_ref() == home)
    }

    /// Whether `rest`, a path below a home folder in lower case, lies where
    /// only macOS keeps credentials: `~/Library`.
    fn macos_only(self, rest: &[&str]) -> bool {
        self == Platform::Linux && rest.first() == Some(&"library")
    }

    /// Whether `rest`, as for [`Platform::macos_only`], lies where only
    /// Linux keeps what the credential rules name, on macOS: the desktop's
    /// keyrings, KeePassXC's `~/.local/state`, Bitcoin Core's `~/.bitcoin`,
    /// the Gecko browsers' profiles in the home, and the wallets', password
    /// managers' and browsers' folders in `~/.config`. They mean nothing on
    /// macOS, so a session's moves there are no rule's business.
    fn linux_only(self, rest: &[&str]) -> bool {
        self == Platform::MacOs
            && match rest {
                _ if logins::linux_only(rest) => true,
                _ if records::linux_only(rest) => true,
                [".bitcoin" | ".gnome2" | ".mozilla" | ".librewolf" | ".waterfox" | ".zen", ..] | [".config", "mozilla", ..] => true,
                [".local", "state", ..] | [".local", "share", "keyrings" | "kwalletd", ..] => true,
                [".config", "atomic" | "ledger live" | "exodus" | "@trezor" | "bitwarden" | "1password" | "keepassxc" | "bravesoftware", ..] => true,
                [".config", "bitwarden cli", ..] => true,
                // GnuPG keeps its keys here on macOS too, but there gpg
                // starts gpg-agent itself, often first in a session: refused
                // the keys, it would fail the developer's own gpg after.
                [".gnupg", ..] => true,
                [".config", app @ ..] => browsers::linux_chromium_root(app).is_some(),
                ["snap" | ".var", ..] => true,
                _ => false,
            }
    }
}

/// The platform whose paths the rules read when a caller names none: the
/// host's. In policy's own tests it is macOS's on any system, since those
/// cases are written in macOS's paths; each Linux case names Linux.
const RULES: Platform = if cfg!(test) { Platform::MacOs } else { Platform::HOST };

/// What of `parts`, a normalised path, lies below a home folder:
/// `/Users/NAME` on macOS, or root's `/private/var/root`, also by `/var/root`,
/// its link; `/home/NAME`, or root's `/root`, on Linux. None for a path in
/// no home.
fn below_home<T: AsRef<str>>(platform: Platform, parts: &[T]) -> Option<&[T]> {
    let is = |part: &T, name: &str| part.as_ref() == name;
    match (platform, parts) {
        (Platform::MacOs, [users, _name, rest @ ..]) if users.as_ref() == "users" => Some(rest),
        (Platform::MacOs, [private, var, root, rest @ ..]) if is(private, "private") && is(var, "var") && is(root, "root") => Some(rest),
        (Platform::MacOs, [var, root, rest @ ..]) if is(var, "var") && is(root, "root") => Some(rest),
        (Platform::Linux, [home, _name, rest @ ..]) if home.as_ref() == "home" => Some(rest),
        (Platform::Linux, [root, rest @ ..]) if root.as_ref() == "root" => Some(rest),
        _ => None,
    }
}

/// What of `parts`, a normalised path, lies below the system's `/etc`: on
/// macOS by `/private/etc` or by `/etc`, its link. Endpoint Security names
/// a file there by `/private/etc`, as its record of an open of `/etc/hosts`
/// showed in the macOS 26 VM; `/etc` is for a path given otherwise.
pub(crate) fn below_etc<T: AsRef<str>>(platform: Platform, parts: &[T]) -> Option<&[T]> {
    match parts {
        [private, etc, rest @ ..] if platform == Platform::MacOs && private.as_ref() == "private" && etc.as_ref() == "etc" => Some(rest),
        [etc, rest @ ..] if etc.as_ref() == "etc" => Some(rest),
        _ => None,
    }
}

/// Split an absolute path into case-folded components, resolving `.`, `..`
/// and empty components. None for a relative path.
///
/// Case is folded as the default APFS volume folds it ([`model::name::fold`]):
/// `\u{212A}` (Kelvin sign) is `k` to it, `É` is `é`, and the long s, sharp
/// s and Latin ligatures are their ASCII letters, so `.zſhenv` is `.zshenv`.
/// APFS also ignores Unicode normalisation, so a name with a precomposed
/// letter (NFC) and one with a letter and a combining mark (NFD) are the
/// same file to it. That is not unified here: it matters only where a
/// protected or planted name holds a non-ASCII letter, and none does.
/// Unverified on a running kernel: that Endpoint Security reports a new
/// name as the caller spelt it.
fn normalise(path: &str) -> Option<Vec<String>> {
    if !path.starts_with('/') {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    let mut parts = path.split('/').filter(|c| !matches!(*c, "" | ".")).peekable();
    // macOS's prefixes that say how the rest is looked up, not where it is,
    // read before any `..` after them.
    let prefix = |c: &&str| match model::name::fold(c).as_str() {
        ".nofollow" => Some(1),
        ".resolve" => Some(2),
        _ => None,
    };
    while let Some(n) = parts.peek().and_then(prefix).filter(|_| RULES == Platform::MacOs) {
        parts.by_ref().take(n).for_each(drop);
    }
    for c in parts {
        match c {
            ".." => {
                out.pop();
            }
            c => out.push(model::name::fold(c)),
        }
    }
    // A path under /System/Volumes/Data/Users is the same file as /Users,
    // which lives on the data volume.
    if out.len() > 3 && out[0] == "system" && out[1] == "volumes" && out[2] == "data" {
        out.drain(..3);
    }
    Some(out)
}

/// A path's components as [`normalise`] gives them, with `/tmp`, `/var` and
/// `/etc` read as their `/private` originals: where an SSH agent's socket
/// lies, whichever of the two names its agent bound it by, since
/// `SSH_AUTH_SOCK` may give either. Unverified on a running kernel: which of
/// the two Endpoint Security reports for a bind's folder.
fn place(path: &str) -> Option<Vec<String>> {
    let mut p = normalise(path)?;
    if matches!(p.first().map(String::as_str), Some("tmp" | "var" | "etc")) {
        p.insert(0, "private".to_owned());
    }
    Some(p)
}

#[cfg(test)]
mod cputime;

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag() -> AgentTag {
        AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "1.1".into(),
            root_token: ProcessToken::for_test(1, 1),
            outer: None,
        }
    }

    /// Each credential's name as a block gives it (`Block::credential` in
    /// `crates/control/src/protocol.rs`), one name each, so `guard`'s words
    /// read the same block from either daemon.
    #[test]
    fn each_credential_has_the_name_a_block_gives_it() {
        let all = [
            (Credential::Aws, "aws"),
            (Credential::SshKey, "ssh_key"),
            (Credential::Npmrc, "npmrc"),
            (Credential::GhHosts, "gh_hosts"),
            (Credential::GitCredentials, "git_credentials"),
            (Credential::Browser, "browser"),
            (Credential::Folder, "folder"),
            (Credential::Guard, "guard"),
            (Credential::Netrc, "netrc"),
            (Credential::RegistryToken, "registry_token"),
            (Credential::CodexLogin, "codex_login"),
            (Credential::ClaudeLogin, "claude_login"),
            (Credential::GeminiLogin, "gemini_login"),
            (Credential::CopilotLogin, "copilot_login"),
            (Credential::CopilotCliLogin, "copilot_cli_login"),
            (Credential::OpenCodeLogin, "opencode_login"),
            (Credential::AiderLogin, "aider_login"),
            (Credential::KiroLogin, "kiro_login"),
            (Credential::ClineLogin, "cline_login"),
            (Credential::OpenClawLogin, "openclaw_login"),
            (Credential::KubeConfig, "kube_config"),
            (Credential::DockerConfig, "docker_config"),
            (Credential::TerraformToken, "terraform_token"),
            (Credential::GcloudLogin, "gcloud_login"),
            (Credential::AzureLogin, "azure_login"),
            (Credential::Wallet, "wallet"),
            (Credential::PasswordStore, "password_store"),
            (Credential::Keychain, "keychain"),
            (Credential::LoginKeychain, "login_keychain"),
            (Credential::DesktopKeyring, "desktop_keyring"),
            (Credential::Agent, "agent"),
            (Credential::Persistence, "persistence"),
            (Credential::Files, "files"),
            (Credential::Terminal, "terminal"),
            (Credential::Launchd, "launchd"),
            (Credential::OtherApp, "other_app"),
            (Credential::LoginPassword, "login_password"),
            (Credential::ScriptSecrets, "script_secrets"),
            (Credential::Closed, "closed"),
            (Credential::Decoy, "decoy"),
            (Credential::Network, "network"),
            (Credential::CiLocated, "ci_located"),
            (Credential::Broker, "broker"),
            (Credential::BrokerHandBack, "broker_hand_back"),
            (Credential::OtherProcess, "other_process"),
            (Credential::Input, "input"),
            (Credential::Settings, "settings"),
            (Credential::Volume, "volume"),
            (Credential::Root, "root"),
            (Credential::Privacy, "privacy"),
            (Credential::Lookalike, "lookalike"),
            (Credential::ToolLogin, "tool_login"),
            (Credential::MailStore, "mail_store"),
            (Credential::SystemSecret, "system_secret"),
            (Credential::Program, "program"),
            (Credential::Device, "device"),
        ];
        for (c, name) in all {
            assert_eq!(c.name(), name, "{c:?}");
        }
        let mut names: Vec<&str> = all.iter().map(|(c, _)| c.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len(), "one name each");
    }

    #[test]
    fn execs_in_agent_sessions_are_logged() {
        let t = tag();
        assert_eq!(decide(EventKind::AuthExec, Some(&t)).would, Verdict::Log);
        assert_eq!(decide(EventKind::AuthExec, None).would, Verdict::Allow);
    }

    /// A script may not start a coding agent; an agent may start another,
    /// and outside any session nothing is refused.
    #[test]
    fn a_script_may_not_start_an_agent() {
        let script = |kind| AgentTag { kind, ..tag() };
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let d = decide_exec(Some(&script(kind)), true);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-012")), "{kind:?}");
            // Any other program it runs is only recorded.
            assert_eq!(decide_exec(Some(&script(kind)), false), decide(EventKind::AuthExec, Some(&script(kind))));
        }
        // A script the agent's own install ran is still a script.
        let inside = AgentTag {
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "1.1".into(), outside: None }),
            ..script(AgentKind::InstallScript)
        };
        assert_eq!(decide_exec(Some(&inside), true).would, Verdict::Deny);
        // Subagents, the self-test and the developer.
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::SelfTest] {
            assert_eq!(decide_exec(Some(&script(kind)), true).would, Verdict::Log, "{kind:?}");
        }
        assert_eq!(decide_exec(None, true), Decision::ALLOW);
    }

    /// A CI step's own session may not start a
    /// coding agent unless its workflow allows it, and the refusal says how
    /// to allow it; a script's inside it never may.
    #[test]
    fn a_ci_step_starts_an_agent_only_if_its_workflow_allows_it() {
        let step = AgentTag { kind: AgentKind::CiStep, ..tag() };
        let d = decide_exec(Some(&step), true);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-012")));
        assert!(d.reason.contains("allow-agents"), "{}", d.reason);
        assert_eq!(decide_exec(Some(&step), false), decide(EventKind::AuthExec, Some(&step)));
        assert_eq!(decide_exec_allowed(Some(&step), true, true), decide(EventKind::AuthExec, Some(&step)));
        // A script inside the step never may, whatever the workflow allows.
        let inside = AgentTag {
            kind: AgentKind::InstallScript,
            outer: Some(model::Outer { kind: AgentKind::CiStep, session: "1.1".into(), outside: None }),
            ..tag()
        };
        let d = decide_exec_allowed(Some(&inside), true, true);
        assert_eq!((d.would, d.reason), (Verdict::Deny, "a coding agent started from a script's session"));
        assert_eq!(decide_exec_allowed(Some(&tag()), true, false).would, Verdict::Log, "an agent's own start of another");
    }

    /// A folder the configuration closes (R-026) is refused to every
    /// session, whether the open reads or writes, even to an agent's own
    /// process, and allowed outside any session with its rule recorded. No
    /// table names such a place, and no consumer can be bound to it.
    #[test]
    fn a_closed_folder_is_refused_to_every_session_and_to_no_one_else() {
        let session = |kind| AgentTag { kind, ..tag() };
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        for kind in [AgentKind::ClaudeCode, AgentKind::GeminiCli, AgentKind::InstallScript, AgentKind::BuildScript] {
            for code in [Code::UNKNOWN, own] {
                for writes in [false, true] {
                    let d = decide_open_access(Some(CLOSED), Some(&session(kind)), &code, &[], writes);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-026")), "{kind:?}, writes {writes}");
                }
            }
        }
        for writes in [false, true] {
            let d = decide_open_access(Some(CLOSED), None, &Code::UNKNOWN, &[], writes);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-026")), "writes {writes}");
        }
        assert_eq!(CLOSED.tier, Tier::Zero);
        let sha = "ab".repeat(32);
        for name in ["ssh", "git", "gh", "aws", "npm", "netrc", "registry", "kubectl", "docker", "terraform"] {
            let c = Consumer::parse(&format!("{name}:file:/usr/bin/{name}:sha256:{sha}")).unwrap();
            assert_ne!(c.credential, CLOSED.credential, "{name}");
        }
        for platform in [Platform::MacOs, Platform::Linux] {
            for path in ["/home/runner/work/_temp/_runner_file_commands/set_env_1", "/home/runner/work/_temp/git-credentials-1.config"] {
                assert_ne!(protected_on(platform, path), Some(CLOSED), "{path}");
            }
        }
    }

    #[test]
    fn netrc_and_registry_tokens_are_protected_and_cargos_own_folders_are_not() {
        for (path, want) in [
            ("/Users/e2/.netrc", NETRC),
            ("/Users/e2/.NETRC", NETRC),
            ("/Users/e2/.cargo/credentials.toml", REGISTRY),
            ("/Users/e2/.cargo/credentials", REGISTRY),
            ("/Users/e2/.pypirc", REGISTRY),
            ("/Users/e2/.gem/credentials", REGISTRY),
        ] {
            assert_eq!(protected(path), Some(want), "{path}");
        }
        for path in [
            "/Users/e2/.cargo/config.toml",
            "/Users/e2/.cargo/bin/cargo",
            "/Users/e2/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.0/Cargo.toml",
            "/Users/e2/.gem/specs/x",
            "/Users/e2/work/.netrc",
            "/Users/e2/.netrc.bak",
        ] {
            assert_eq!(protected(path), None, "{path}");
        }
        // The folders themselves hold a token; folders inside them do not.
        assert_eq!(holds_protected("/Users/e2/.cargo"), Some(REGISTRY));
        assert_eq!(holds_protected("/Users/e2/.gem"), Some(REGISTRY));
        assert_eq!(holds_protected("/Users/e2/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f"), None);
        // An agent session may not read them; the developer may.
        let tag = model::AgentTag {
            kind: model::AgentKind::InstallScript,
            session: "1.1".into(),
            root_token: model::ProcessToken::for_test(1, 1),
            outer: None,
        };
        let d = decide_open("/Users/e2/.cargo/credentials.toml", Some(&tag), &Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-010")));
        assert_eq!(decide_open("/Users/e2/.netrc", None, &Code::UNKNOWN, &[]).would, Verdict::Allow);
        assert_eq!(Consumer::parse("netrc:platform:com.apple.curl").unwrap().credential, Credential::Netrc);
        assert_eq!(Consumer::parse("registry:platform:x").unwrap().credential, Credential::RegistryToken);
    }

    /// Cloud, cluster and container credentials (R-015): each is refused to
    /// a session, but to its own bound tool; the Google Cloud and Azure CLIs
    /// can be bound to nothing; the developer reads each; and their folders
    /// may not be moved from a session, though what is inside them may.
    #[test]
    fn cloud_cluster_and_container_credentials_are_protected() {
        for (path, want) in [
            ("/Users/e2/.kube/config", KUBE),
            ("/Users/e2/.docker/config.json", DOCKER),
            ("/Users/e2/.terraform.d/credentials.tfrc.json", TERRAFORM),
            ("/Users/e2/.config/gcloud/credentials.db", GCLOUD),
            ("/Users/e2/.config/gcloud/credentials.db-journal", GCLOUD),
            ("/Users/e2/.config/gcloud/access_tokens.db", GCLOUD),
            ("/Users/e2/.config/gcloud/application_default_credentials.json", GCLOUD),
            ("/Users/e2/.azure/msal_token_cache.json", AZURE),
            ("/Users/e2/.azure/msal_token_cache.bin", AZURE),
            ("/Users/e2/.azure/accessTokens.json", AZURE),
        ] {
            assert_eq!(protected(path), Some(want), "{path}");
            assert_eq!(want.rule, "R-015");
        }
        for path in [
            "/Users/e2/.kube/cache/discovery/x.json",
            "/Users/e2/.docker/contexts/meta/x/meta.json",
            "/Users/e2/.terraform.d/plugin-cache/x",
            "/Users/e2/.config/gcloud/configurations/config_default",
            "/Users/e2/.config/gcloud/logs/x.log",
            "/Users/e2/.azure/azureProfile.json",
            "/Users/e2/work/.kube/config",
        ] {
            assert_eq!(protected(path), None, "{path}");
        }
        for (dir, want) in [
            ("/Users/e2/.kube", KUBE),
            ("/Users/e2/.docker", DOCKER),
            ("/Users/e2/.terraform.d", TERRAFORM),
            ("/Users/e2/.config/gcloud", GCLOUD),
            ("/Users/e2/.azure", AZURE),
        ] {
            assert_eq!(holds_protected(dir), Some(want), "{dir}");
        }
        assert_eq!(holds_protected("/Users/e2/.kube/cache"), None);

        let cs: Vec<Consumer> = ["terraform:team:D38WU7D763:terraform", &format!("kubectl:cdhash:{GH_CDHASH}"), &format!("docker:cdhash:{SSH_CDHASH}")]
            .iter()
            .map(|s| Consumer::parse(s).unwrap())
            .collect();
        let t = tag();
        let terraform = code("terraform", Some("D38WU7D763"), false, GIT_CDHASH);
        let kubectl = code("a.out", None, false, GH_CDHASH);
        let docker = code("a.out", None, false, SSH_CDHASH);
        let python = code("python3.13", None, false, GIT_CDHASH);
        let open = |path: &str, c: &Code<'_>| decide_open(path, Some(&t), c, &cs).would;
        assert_eq!(open("/Users/e2/.terraform.d/credentials.tfrc.json", &terraform), Verdict::Allow);
        assert_eq!(open("/Users/e2/.kube/config", &kubectl), Verdict::Allow);
        assert_eq!(open("/Users/e2/.docker/config.json", &docker), Verdict::Allow);
        // Each tool only its own, and another build of kubectl not at all.
        assert_eq!(open("/Users/e2/.docker/config.json", &kubectl), Verdict::Deny);
        assert_eq!(open("/Users/e2/.kube/config", &terraform), Verdict::Deny);
        assert_eq!(open("/Users/e2/.kube/config", &code("a.out", None, false, GIT_CDHASH)), Verdict::Deny);
        // Nothing reads the Google Cloud or Azure files from a session.
        for path in ["/Users/e2/.config/gcloud/credentials.db", "/Users/e2/.azure/msal_token_cache.json"] {
            for c in [&terraform, &kubectl, &docker, &python] {
                assert_eq!(open(path, c), Verdict::Deny, "{path}");
            }
            assert_eq!(decide_open(path, None, &python, &cs).would, Verdict::Allow, "the developer's own");
        }
        // A bound tool still may not rewrite its credential from a session.
        assert_eq!(decide_open_access(Some(KUBE), Some(&t), &kubectl, &cs, true).would, Verdict::Deny);
        assert!(Consumer::parse("gcloud:platform:x").is_err() && Consumer::parse("azure:platform:x").is_err());
        assert_eq!(Consumer::parse("kubectl:platform:x").unwrap().credential, Credential::KubeConfig);
    }

    /// minikube's client and CA keys are kubectl's, the Docker CLI's TLS key
    /// and Docker Machine's keys the Docker CLI's (R-015), on both systems:
    /// refused to a session but to the bound tool, read by the developer;
    /// their folders may not be moved from a session, minikube's caches may.
    #[test]
    fn minikube_and_docker_tls_keys_are_their_own_tools() {
        let cs: Vec<Consumer> = [&format!("kubectl:cdhash:{GH_CDHASH}"), &format!("docker:cdhash:{SSH_CDHASH}")]
            .iter()
            .map(|s| Consumer::parse(s).unwrap())
            .collect();
        let (kubectl, docker) = (code("a.out", None, false, GH_CDHASH), code("a.out", None, false, SSH_CDHASH));
        let t = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        for (platform, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev")] {
            for (rel, want, tool) in [
                (".minikube/client.key", KUBE, &kubectl),
                (".minikube/ca.key", KUBE, &kubectl),
                (".minikube/profiles/minikube/client.key", KUBE, &kubectl),
                (".minikube/profiles/dev-2/client.key", KUBE, &kubectl),
                (".docker/key.pem", DOCKER, &docker),
                (".docker/machine/certs/key.pem", DOCKER, &docker),
                (".docker/machine/certs/ca-key.pem", DOCKER, &docker),
            ] {
                let path = format!("{home}/{rel}");
                assert_eq!(protected_on(platform, &path), Some(want), "{path}");
                let open = |t: Option<&AgentTag>, c: &Code<'_>| {
                    let d = decide_open_on(platform, &path, t, c, &cs);
                    (d.would, d.rule)
                };
                assert_eq!(open(Some(&t), tool), (Verdict::Allow, Some("R-015")), "{path}: its own tool");
                assert_eq!(open(Some(&t), &Code::UNKNOWN), (Verdict::Deny, Some("R-015")), "{path}");
                assert_eq!(open(Some(&script), &Code::UNKNOWN), (Verdict::Deny, Some("R-015")), "{path}");
                assert_eq!(open(None, &Code::UNKNOWN), (Verdict::Allow, Some("R-015")), "{path}: the developer");
            }
            // Only its own tool: kubectl is no reader of the Docker keys.
            assert_eq!(decide_open_on(platform, &format!("{home}/.docker/key.pem"), Some(&t), &kubectl, &cs).would, Verdict::Deny);
            for rel in [
                ".minikube/profiles/minikube/client.crt",
                ".minikube/profiles/minikube/config.json",
                ".minikube/ca.crt",
                ".minikube/cache/images/arm64/x.tar",
                ".minikube/client.key.bak",
                ".docker/cert.pem",
                ".docker/ca.pem",
                ".docker/machine/machines/default/config.json",
                ".docker/contexts/key.pem",
                "work/.minikube/client.key",
                "work/.docker/key.pem",
            ] {
                assert_eq!(protected_on(platform, &format!("{home}/{rel}")), None, "{rel}");
            }
            for (rel, want) in [
                (".minikube", KUBE),
                (".minikube/profiles", KUBE),
                (".minikube/profiles/minikube", KUBE),
                (".docker/machine", DOCKER),
                (".docker/machine/certs", DOCKER),
            ] {
                let dir = format!("{home}/{rel}");
                assert_eq!(holds_protected_on(platform, &dir), Some(want), "{dir}");
                let d = decide_move_on(platform, &dir, &format!("{home}/w/moved"), true, Some(&t), &Code::UNKNOWN, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-015")), "{dir}");
                assert_eq!(decide_move_on(platform, &dir, &format!("{home}/w/moved"), true, None, &Code::UNKNOWN, &cs).would, Verdict::Allow, "{dir}");
            }
            for rel in [".minikube/cache", ".minikube/machines", ".docker/machine/machines"] {
                assert_eq!(holds_protected_on(platform, &format!("{home}/{rel}")), None, "{rel}");
            }
            for (rel, want) in [(".minikube", Some(KUBE)), (".minikube/profiles/minikube", Some(KUBE)), (".minikube/profiles", None), (".docker/machine/certs", Some(DOCKER))] {
                assert_eq!(credential_folder_on(platform, &format!("{home}/{rel}")), want, "{rel}");
            }
        }
    }

    /// A process started with a `DYLD_` variable in its environment stands
    /// as no credential's consumer and no agent owning its login, in any
    /// session, whatever its signature: the bound `kubectl` is refused its
    /// credential with one and allowed it without; `ssh` may not connect
    /// to an agent socket nor link in `~/.ssh`; `gh` may not rename onto
    /// its token; and an agent may not read, renew or remove its own login.
    /// Outside any session nothing changes, and an exception the developer
    /// granted still covers the program.
    #[test]
    fn a_process_started_with_dyld_variables_is_no_consumer_and_no_owner() {
        let cs: Vec<Consumer> = consumers().into_iter().chain([Consumer::parse(&format!("kubectl:cdhash:{SSH_CDHASH}")).unwrap()]).collect();
        let t = tag();
        let injected = |c: Code<'static>| Code { dyld_env: true, ..c };
        let kubectl = code("a.out", None, false, SSH_CDHASH);
        let d = decide_open("/Users/e2/.kube/config", Some(&t), &kubectl, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-015")), "without the variable");
        let d = decide_open("/Users/e2/.kube/config", Some(&t), &injected(kubectl), &cs);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-015")), "with it");
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        assert_eq!(decide_open("/Users/e2/.kube/config", Some(&script), &injected(kubectl), &cs).would, Verdict::Deny);
        // Platform binaries too, though the hardened runtime protects them.
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        assert_eq!(decide_open("/Users/e2/.ssh/id_ed25519", Some(&t), &injected(ssh), &cs).would, Verdict::Deny);
        let sock = agent_socket("/private/var/run/com.apple.launchd.x/Listeners");
        assert_eq!(decide_connect(sock, Some(&t), &ssh, &cs).would, Verdict::Allow);
        assert_eq!(decide_connect(sock, Some(&t), &injected(ssh), &cs).would, Verdict::Deny);
        assert_eq!(decide_link_in("/Users/e2/.ssh/cm-x", Some(&t), &injected(ssh), &cs).would, Verdict::Deny);
        let gh = code("a.out", None, false, GH_CDHASH);
        let (tmp, hosts) = ("/Users/e2/.config/gh/hosts.yml.tmp", "/Users/e2/.config/gh/hosts.yml");
        assert_eq!(decide_move(tmp, hosts, false, Some(&t), &gh, &cs).would, Verdict::Allow);
        assert_eq!(decide_move(tmp, hosts, false, Some(&t), &injected(gh), &cs).would, Verdict::Deny);
        // An agent's own login, signed or a script's.
        let session = |kind| AgentTag { kind, ..tag() };
        let codex = code("codex", Some("2DC432GLL2"), false, GIT_CDHASH);
        let gemini = Code { agent_own: true, ..code("node", None, false, GIT_CDHASH) };
        for (path, kind, own) in [
            ("/Users/e2/.codex/auth.json", AgentKind::Codex, codex),
            (GEMINI_FILES[0], AgentKind::GeminiCli, gemini),
        ] {
            let p = protected(path);
            assert_eq!(decide_open(path, Some(&session(kind)), &own, &cs).would, Verdict::Allow, "{path}");
            let d = decide_open(path, Some(&session(kind)), &injected(own), &cs);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-011")), "{path}");
            assert_eq!(decide_open_access(p, Some(&session(kind)), &injected(own), &cs, true).would, Verdict::Deny, "{path}");
            assert_eq!(decide_rename(&format!("{path}.tmp"), path, false, Some(&session(kind)), &injected(own), &cs).would, Verdict::Deny, "{path}");
            assert_eq!(decide_remove(p, Some(&session(kind)), &injected(own)).would, Verdict::Deny, "{path}");
            assert!(!agent_owns(p.unwrap().credential, &session(kind), &injected(own)));
        }
        assert!(!owns(Credential::CodexLogin, &injected(codex)) && owns(Credential::CodexLogin, &codex));
        // Outside any session nothing changes.
        for (path, c) in [("/Users/e2/.kube/config", kubectl), ("/Users/e2/.codex/auth.json", codex), ("/Users/e2/.aws/credentials", ssh)] {
            assert_eq!(decide_open(path, None, &injected(c), &cs), decide_open(path, None, &c, &cs), "{path}");
        }
        assert_eq!(decide_connect(sock, None, &injected(ssh), &cs), decide_connect(sock, None, &ssh, &cs));
        assert_eq!(decide_move(tmp, hosts, false, None, &injected(gh), &cs), decide_move(tmp, hosts, false, None, &gh, &cs));
        // An exception names the program by its identity alone, so it still
        // covers it; a pause is untouched.
        let ex = grant::Exception::restore(
            grant::FileKey { device: 1, inode: 2 },
            grant::Grantee::Tool(Identity::CdHash(parse_cdhash(SSH_CDHASH).unwrap())),
            std::time::SystemTime::now() + std::time::Duration::from_secs(60),
        );
        let guards = grant::Guards { exceptions: std::slice::from_ref(&ex), pause: None };
        let d = grant::decide_open_guarded(Some(KUBE), Some(grant::FileKey { device: 1, inode: 2 }), Some(&t), &injected(kubectl), &cs, &guards, std::time::SystemTime::now(), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Allow, Some(model::Guard::Exception)));
    }

    const METAMASK: &str = "nkbihfbeogaeaoehlefnkodbefgpgknn";

    /// Wallets and password managers (R-019): each store is refused to a
    /// session, whatever program asks, and no exception or pause uncovers
    /// it; the developer reads it; a lookalike is not matched; and the
    /// folders that hold one may not be moved from a session.
    #[test]
    fn wallets_and_password_managers_are_refused_to_sessions() {
        let s = "/Users/e2/Library/Application Support";
        let wallets = [
            "/Users/e2/.electrum/wallets/default_wallet".to_owned(),
            format!("{s}/Bitcoin/wallets/main/wallet.dat"),
            format!("{s}/Bitcoin/wallet.dat"),
            format!("{s}/Bitcoin/wallet.dat-journal"),
            format!("{s}/Bitcoin/signet/wallets/w/wallet.dat"),
            "/Users/e2/.walletwasabi/client/Wallets/Wallet1.json".to_owned(),
            format!("{s}/atomic/Local Storage/leveldb/000003.log"),
            format!("{s}/Exodus/exodus.wallet/seed.seco"),
            format!("{s}/Ledger Live/app.json"),
            format!("{s}/@trezor/suite-desktop/IndexedDB/x"),
            format!("{s}/Google/Chrome/Default/Local Extension Settings/{METAMASK}/000003.log"),
            format!("{s}/Google/Chrome/Profile 2/IndexedDB/chrome-extension_{METAMASK}_0.indexeddb.leveldb/LOG"),
            format!("{s}/Google/Chrome Canary/Default/Local Extension Settings/acmacodkjbdgmoleebolmdjonilkdbch/x"),
            format!("{s}/BraveSoftware/Brave-Browser/Default/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/CURRENT"),
            format!("{s}/Vivaldi/Default/Local Extension Settings/hnfanknocfeofbddgcijnmhnfnkdnaad/LOCK"),
            format!("{s}/com.operasoftware.Opera/Local Extension Settings/egjidjbpglichdcondbcbdnbeeppgdph/x"),
            format!("{s}/Arc/User Data/Default/Local Extension Settings/dmkamcknogkgcdfhhbddcghachkejeap/x"),
            format!("{s}/Microsoft Edge/Default/Local Extension Settings/{METAMASK}/x"),
            format!("{s}/Chromium/Default/Local Extension Settings/{METAMASK}/x"),
        ];
        let firefox = format!("{s}/Firefox/Profiles/x.default-release/storage/default/moz-extension+++0b6c1a2e-1d2c-4f0e-9a8b-123456789abc^userContextId=4294967295/idb/x.sqlite");
        let passwords = [
            format!("{s}/Bitwarden/data.json"),
            "/Users/e2/Library/Containers/com.bitwarden.desktop/Data/Library/Application Support/Bitwarden/data.json".to_owned(),
            "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/1password.sqlite".to_owned(),
            "/Users/e2/Documents/Passwords.kdbx".to_owned(),
            "/Users/e2/Dropbox/old.KDB".to_owned(),
            format!("{s}/KeePassXC/keepassxc.ini"),
            "/Users/e2/Library/Caches/KeePassXC/keepassxc.ini".to_owned(),
            "/Users/e2/Documents/Enpass/Vaults/primary/vault.enpassdb".to_owned(),
            "/Users/e2/Library/Containers/in.sinew.Enpass-Desktop/Data/Documents/Vaults/primary/vault.enpassdb".to_owned(),
        ];
        let all: Vec<(&str, Protected)> = wallets
            .iter()
            .map(|p| (p.as_str(), WALLET))
            .chain([(firefox.as_str(), EXTENSION_STORE)])
            .chain(passwords.iter().map(|p| (p.as_str(), PASSWORD_STORE)))
            .collect();
        let cs = consumers();
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        let signed = code("com.example.wallet", Some("ABCDE12345"), false, GH_CDHASH);
        let platform = code("com.apple.cat", None, true, SSH_CDHASH);
        let guards = grant::Guards {
            exceptions: &[grant::Exception::restore(
                grant::FileKey { device: 1, inode: 2 },
                grant::Grantee::Session(agent.session.clone()),
                std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            )],
            pause: Some(grant::Pause::until(std::time::SystemTime::now() + std::time::Duration::from_secs(60))),
        };
        for (path, want) in &all {
            assert_eq!(protected(path), Some(*want), "{path}");
            assert_eq!((want.rule, want.tier), ("R-019", Tier::Zero));
            for t in [&agent, &script] {
                for c in [Code::UNKNOWN, signed, platform] {
                    let d = decide_open(path, Some(t), &c, &cs);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-019")), "{path}");
                }
            }
            let d = grant::decide_open_guarded(protected(path), Some(grant::FileKey { device: 1, inode: 2 }), Some(&agent), &platform, &cs, &guards, std::time::SystemTime::now(), false);
            assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None), "{path}: no exception or pause");
            let d = decide_open(path, None, &platform, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-019")), "{path}: the developer");
            // Moved away or linked from a session, refused.
            assert_eq!(decide_move(path, "/Users/e2/w/x", false, Some(&agent), &signed, &cs).would, Verdict::Deny, "{path}");
        }
        for path in [
            "/Users/e2/.electrum/config",
            "/Users/e2/.electrum/wallets",
            "/Users/e2/work/.electrum/wallets/default_wallet",
            &format!("{s}/Bitcoin/blocks/blk00000.dat"),
            &format!("{s}/Bitcoin/bitcoin.conf"),
            &format!("{s}/Bitcoin/wallet.dat.bak"),
            &format!("{s}/Bitcoinx/wallets/w/wallet.dat"),
            &format!("{s}/Exodus/Cache/x"),
            &format!("{s}/Google/Chrome/Default/Local Extension Settings/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/000003.log"),
            &format!("{s}/Google/Chrome/Default/Local Extension Settings/{METAMASK}"),
            &format!("{s}/Google/Chrome/Default/IndexedDB/https_example.com_0.indexeddb.leveldb/LOG"),
            &format!("{s}/Google/Chrome/Default/IndexedDB/chrome-extension_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_0.indexeddb.leveldb/LOG"),
            &format!("{s}/SomeBrowser/Default/Local Extension Settings/{METAMASK}/x"),
            &format!("{s}/Firefox/Profiles/x.default/storage/default/https+++example.com/ls/data.sqlite"),
            &format!("{s}/KeePassXC/other.ini"),
            &format!("{s}/Bitwardenx/data.json"),
            "/Users/e2/notes.kdbx.txt",
            "/Users/e2/Documents/Enpassx/vault",
            "/Users/e2/Documents/report.pdf",
            "/Users/e2/Library/Containers/com.bitwarden.desktop/Data/Library/Caches/x",
            "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data",
            "/tmp/x.kdbx",
        ] {
            assert_eq!(protected(path), None, "{path}");
            assert_eq!(decide_open(path, Some(&agent), &Code::UNKNOWN, &cs).would, Verdict::Allow, "{path}");
        }
        // The folders: a store's, those inside it, and those above it.
        for (dir, want) in [
            ("/Users/e2/.electrum", WALLET),
            ("/Users/e2/.electrum/wallets", WALLET),
            (&format!("{s}/Bitcoin") as &str, WALLET),
            (&format!("{s}/Bitcoin/testnet3"), WALLET),
            (&format!("{s}/Bitcoin/wallets/main"), WALLET),
            ("/Users/e2/.walletwasabi/client", WALLET),
            (&format!("{s}/atomic"), WALLET),
            (&format!("{s}/Exodus"), WALLET),
            (&format!("{s}/Exodus/exodus.wallet"), WALLET),
            (&format!("{s}/Ledger Live/Local Storage"), WALLET),
            (&format!("{s}/@trezor"), WALLET),
            (&format!("{s}/Google/Chrome/Default/Local Extension Settings/{METAMASK}"), WALLET),
            // The browsers' own folders above them are R-005's.
            (&format!("{s}/Vivaldi"), BROWSER),
            (&format!("{s}/Vivaldi/Default"), BROWSER),
            (&format!("{s}/Google/Chrome Beta/Default/IndexedDB"), BROWSER),
            (&format!("{s}/Firefox/Profiles/x/storage/default/moz-extension+++abc"), EXTENSION_STORE),
            (&format!("{s}/Bitwarden"), PASSWORD_STORE),
            ("/Users/e2/Library/Containers/com.bitwarden.desktop", PASSWORD_STORE),
            ("/Users/e2/Library/Containers/in.sinew.Enpass-Desktop/Data", PASSWORD_STORE),
            ("/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password", PASSWORD_STORE),
            ("/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data", PASSWORD_STORE),
            (&format!("{s}/KeePassXC"), PASSWORD_STORE),
            ("/Users/e2/Library/Caches/KeePassXC", PASSWORD_STORE),
            ("/Users/e2/Documents/Enpass", PASSWORD_STORE),
            ("/Users/e2/Documents", FOLDER),
        ] {
            assert_eq!(holds_protected(dir), Some(want), "{dir}");
            let d = decide_move(dir, "/Users/e2/w/moved", true, Some(&agent), &signed, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(want.rule)), "{dir}");
            assert_eq!(decide_move(dir, "/Users/e2/w/moved", true, None, &signed, &cs).would, Verdict::Allow, "{dir}");
        }
        for dir in [
            &format!("{s}/Bitcoinx") as &str,
            &format!("{s}/SomeBrowser/Default"),
            "/Users/e2/.electrumx",
            "/Users/e2/Documents/Projects",
            "/Users/e2/Library/Containers/com.example.other",
        ] {
            assert_eq!(holds_protected(dir), None, "{dir}");
            assert_eq!(decide_move(dir, "/Users/e2/w/moved", true, Some(&agent), &signed, &cs).would, Verdict::Allow, "{dir}");
        }
        // A link made in a store's folder, refused; beside one, not.
        assert_eq!(decide_link_in("/Users/e2/.electrum/wallets/x.tmp", Some(&agent), &signed, &cs).would, Verdict::Deny);
        assert_eq!(decide_link_in(&format!("{s}/Bitcoin/x"), Some(&agent), &signed, &cs).would, Verdict::Deny);
        assert_eq!(decide_link_in(&format!("{s}/SomeBrowser/Default/x"), Some(&agent), &signed, &cs).would, Verdict::Allow);
        // No consumer may be bound to them.
        for name in ["wallet", "password", "keepassxc", "bitwarden"] {
            assert!(Consumer::parse(&format!("{name}:platform:x")).is_err(), "{name}");
        }
    }

    /// R-005 in every Chromium-family root: Chrome's Beta, Dev and Canary
    /// builds, Vivaldi and Opera as well as the first five. Each root's
    /// cookie, login and web data stores, in a profile or, as Opera may keep
    /// them, at the root, are refused to a session and read by the
    /// developer; a lookalike root is not matched; and the root's folders
    /// may not be moved from a session.
    #[test]
    fn every_chromium_familys_stores_are_protected() {
        let s = "/Users/e2/Library/Application Support";
        let cs = consumers();
        let agent = tag();
        for root in [
            "Google/Chrome",
            "Google/Chrome Beta",
            "Google/Chrome Dev",
            "Google/Chrome Canary",
            "Google/Chrome for Testing",
            "Chromium",
            "Microsoft Edge",
            "Microsoft Edge Beta",
            "Microsoft Edge Dev",
            "Microsoft Edge Canary",
            "BraveSoftware/Brave-Browser",
            "BraveSoftware/Brave-Browser-Beta",
            "BraveSoftware/Brave-Browser-Nightly",
            "Vivaldi",
            "com.operasoftware.Opera",
            "com.operasoftware.OperaGX",
            "Arc/User Data",
        ] {
            for store in ["Default/Cookies", "Profile 1/Login Data", "Default/Web Data-journal", "Default/Network/Cookies", "Cookies"] {
                let path = format!("{s}/{root}/{store}");
                assert_eq!(protected(&path), Some(BROWSER), "{path}");
                let d = decide_open(&path, Some(&agent), &Code::UNKNOWN, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-005")), "{path}");
                assert_eq!(decide_open(&path, None, &Code::UNKNOWN, &cs).would, Verdict::Allow, "{path}");
            }
            assert_eq!(protected(&format!("{s}/{root}/Default/Preferences")), None, "{root}");
            for dir in [format!("{s}/{root}"), format!("{s}/{root}/Default")] {
                assert_eq!(holds_protected(&dir), Some(BROWSER), "{dir}");
                let d = decide_move(&dir, "/Users/e2/w/b", true, Some(&agent), &Code::UNKNOWN, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-005")), "{dir}");
            }
        }
        for path in [
            "Google/Chrome Betax/Default/Cookies",
            "Google/Chrome for Testingx/Default/Cookies",
            "Microsoft Edge Stable/Default/Cookies",
            "BraveSoftware/Brave-Browser-Dev/Default/Cookies",
            "Vivaldix/Default/Cookies",
            "com.operasoftware.Operax/Default/Cookies",
            "SomeBrowser/Default/Cookies",
        ] {
            assert_eq!(protected(&format!("{s}/{path}")), None, "{path}");
        }
        // A new root's wallet extensions are R-019's, as the others' are.
        let wallet = format!("{s}/Microsoft Edge Beta/Default/Local Extension Settings/{METAMASK}/000003.log");
        assert_eq!(protected(&wallet), Some(WALLET));
        // The developer, outside every session, reads every one.
        assert_eq!(decide_open(&format!("{s}/Google/Chrome for Testing/Default/Cookies"), None, &Code::UNKNOWN, &cs).would, Verdict::Allow);
    }

    /// R-005 in every Gecko browser's profiles on macOS: Firefox's, Zen's,
    /// LibreWolf's and Waterfox's cookie, login and key stores, refused to
    /// a session and read by the developer; their profiles' other files and
    /// a lookalike folder are not; each profile folder may not be moved
    /// from a session, and each extension's storage is R-019's.
    #[test]
    fn every_gecko_browsers_stores_are_protected_on_macos() {
        let s = "/Users/e2/Library/Application Support";
        let cs = consumers();
        let (agent, script) = (tag(), AgentTag { kind: AgentKind::InstallScript, ..tag() });
        for browser in ["Firefox", "zen", "LibreWolf", "Waterfox"] {
            for store in ["cookies.sqlite", "cookies.sqlite-wal", "logins.json", "key4.db", "key3.db"] {
                let path = format!("{s}/{browser}/Profiles/abc.default-release/{store}");
                assert_eq!(protected(&path), Some(BROWSER), "{path}");
                for t in [&agent, &script] {
                    let d = decide_open(&path, Some(t), &Code::UNKNOWN, &cs);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-005")), "{path}");
                }
                assert_eq!(decide_open(&path, None, &Code::UNKNOWN, &cs).would, Verdict::Allow, "{path}");
            }
            for rel in ["Profiles/abc/places.sqlite", "Profiles/abc/prefs.js", "Profiles/abc/sub/cookies.sqlite", "profiles.ini"] {
                assert_eq!(protected(&format!("{s}/{browser}/{rel}")), None, "{browser}/{rel}");
            }
            let profile = format!("{s}/{browser}/Profiles/abc");
            assert_eq!(credential_folder(&profile), Some(BROWSER), "{profile}");
            assert_eq!(holds_protected(&profile), Some(BROWSER), "{profile}");
            let d = decide_move(&profile, "/Users/e2/w/p", true, Some(&agent), &Code::UNKNOWN, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-005")), "{profile}");
            let storage = format!("{profile}/storage/default/moz-extension+++0b6c1a2e-1d2c-4f0e-9a8b-123456789abc/idb/x.sqlite");
            assert_eq!(protected(&storage), Some(EXTENSION_STORE), "{storage}");
        }
        for path in ["Zenx/Profiles/abc/cookies.sqlite", "LibreWolf-old/Profiles/abc/logins.json", "Thunderbird/Profiles/abc/logins.json"] {
            assert_eq!(protected(&format!("{s}/{path}")), None, "{path}");
        }
        assert_eq!(protected_on(Platform::Linux, "/home/dev/Library/Application Support/zen/Profiles/abc/cookies.sqlite"), None);
    }

    /// R-019 for more desktop wallets: Bitcoin Core's, Exodus's, Atomic's,
    /// Ledger Live's and Trezor Suite's in their Linux folders, and
    /// Sparrow's and Monero's or Feather's on both systems, refused to
    /// every session and read by the developer; their other files, a
    /// lookalike folder and Bitcoin Core's chain are not; and the folders
    /// that hold them may not be moved from a session.
    #[test]
    fn more_desktop_wallets_are_refused_to_sessions() {
        let (agent, script) = (tag(), AgentTag { kind: AgentKind::InstallScript, ..tag() });
        let linux_only = [
            ".bitcoin/wallets/main/wallet.dat",
            ".bitcoin/wallet.dat",
            ".bitcoin/wallet.dat-journal",
            ".bitcoin/testnet3/wallets/w/wallet.dat",
            ".bitcoin/signet/wallets/w/wallet.dat",
            ".bitcoin/regtest/wallets/x",
            ".config/Exodus/exodus.wallet/seed.seco",
            ".config/atomic/Local Storage/leveldb/000003.log",
            ".config/Ledger Live/app.json",
            ".config/@trezor/suite-desktop/IndexedDB/x",
        ];
        let both = [".sparrow/wallets/hot.mv.db", ".sparrow/testnet/wallets/t.mv.db", ".local/share/sparrow/wallets/w", ".local/share/sparrow/signet/wallets/w", "Monero/wallets/main/main.keys"];
        for (platform, home, rels) in [(Platform::Linux, "/home/dev", [&linux_only[..], &both[..]].concat()), (Platform::MacOs, "/Users/e2", both.to_vec())] {
            for rel in rels {
                let path = format!("{home}/{rel}");
                assert_eq!(protected_on(platform, &path), Some(WALLET), "{path}");
                for t in [&agent, &script] {
                    let d = decide_open_on(platform, &path, Some(t), &Code::UNKNOWN, &[]);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-019")), "{path}");
                }
                assert_eq!(decide_open_on(platform, &path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}: the developer");
            }
        }
        for rel in [
            ".bitcoin/blocks/blk00000.dat",
            ".bitcoin/chainstate/000001.ldb",
            ".bitcoin/bitcoin.conf",
            ".bitcoin/wallet.dat.bak",
            ".bitcoinx/wallets/w/wallet.dat",
            ".config/Exodus/Cache/x",
            ".sparrow/sparrow.log",
            ".sparrow/config",
            ".local/share/sparrow/certs/x",
            "Monero/monero-wallet-gui.log",
            "work/Monero/wallets/w.keys",
        ] {
            assert_eq!(protected_on(Platform::Linux, &format!("/home/dev/{rel}")), None, "{rel}");
        }
        for (rel, moved) in [
            (".bitcoin", true),
            (".bitcoin/testnet3", true),
            (".bitcoin/wallets", true),
            (".config/Exodus", true),
            (".config/atomic", true),
            (".sparrow", true),
            (".sparrow/testnet", true),
            (".local/share/sparrow", true),
            ("Monero", true),
            ("Monero/wallets", true),
            (".bitcoin/blocks", false),
            (".bitcoin/chainstate", false),
            (".config/Exodus/Cache", false),
        ] {
            let dir = format!("/home/dev/{rel}");
            assert_eq!(holds_protected_on(Platform::Linux, &dir) == Some(WALLET), moved, "{dir}");
            let d = decide_move_on(Platform::Linux, &dir, "/home/dev/w/moved", true, Some(&agent), &Code::UNKNOWN, &[]);
            assert_eq!(d.would == Verdict::Deny, moved, "{dir}");
        }
        assert_eq!(credential_folder_on(Platform::Linux, "/home/dev/.bitcoin"), Some(WALLET));
    }

    /// R-019 for the password managers' Linux folders: Bitwarden's desktop
    /// app's, 1Password 8's and KeePassXC's settings, refused to every
    /// session and read by the developer, their folders kept from a
    /// session's moves. The snap's and Flatpak's builds are not named yet;
    /// Bitwarden's command-line tool's folder is (`tests/linux_home.rs`).
    #[test]
    fn linux_password_managers_are_refused_to_sessions() {
        let linux = Platform::Linux;
        let (agent, script) = (tag(), AgentTag { kind: AgentKind::InstallScript, ..tag() });
        for rel in [
            ".config/Bitwarden/data.json",
            ".config/Bitwarden/Local Storage/leveldb/000003.log",
            ".config/1Password/1password.sqlite",
            ".config/keepassxc/keepassxc.ini",
            ".local/state/keepassxc/keepassxc.ini",
        ] {
            for home in ["/home/dev", "/root"] {
                let path = format!("{home}/{rel}");
                assert_eq!(protected_on(linux, &path), Some(PASSWORD_STORE), "{path}");
                for t in [&agent, &script] {
                    let d = decide_open_on(linux, &path, Some(t), &Code::UNKNOWN, &[]);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-019")), "{path}");
                }
                assert_eq!(decide_open_on(linux, &path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}: the developer");
            }
        }
        for rel in [
            ".config/keepassxc/other.ini",
            ".config/Bitwardenx/data.json",
            ".local/state/nvim/shada/main.shada",
            "snap/bitwarden/current/.config/Bitwarden/data.json",
            ".var/app/com.bitwarden.desktop/config/Bitwarden/data.json",
        ] {
            assert_eq!(protected_on(linux, &format!("/home/dev/{rel}")), None, "{rel}");
        }
        for rel in [".config/Bitwarden", ".config/1Password", ".config/keepassxc", ".local/state", ".local/state/keepassxc"] {
            let dir = format!("/home/dev/{rel}");
            assert_eq!(holds_protected_on(linux, &dir), Some(PASSWORD_STORE), "{dir}");
            let d = decide_move_on(linux, &dir, "/home/dev/w/moved", true, Some(&agent), &Code::UNKNOWN, &[]);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-019")), "{dir}");
        }
        assert_eq!(holds_protected_on(linux, "/home/dev/.local/state/nvim"), None);
    }

    /// The places only Linux keeps are no places on macOS,
    /// where they mean nothing, so a macOS session's read or move of them is
    /// no rule's; a password database there is still one, and the places
    /// both systems keep are unchanged.
    #[test]
    fn linux_only_places_mean_nothing_on_macos() {
        let mac = Platform::MacOs;
        for rel in [
            ".local/share/keyrings/login.keyring",
            ".gnome2/keyrings/default.keyring",
            ".local/state/keepassxc/keepassxc.ini",
            ".config/keepassxc/keepassxc.ini",
            ".bitcoin/wallets/w/wallet.dat",
            ".config/Bitwarden/data.json",
            ".config/1Password/1password.sqlite",
            ".config/Exodus/exodus.wallet/seed.seco",
            &format!(".config/google-chrome/Default/Local Extension Settings/{METAMASK}/x"),
            ".mozilla/firefox/abc/storage/default/moz-extension+++x/y",
        ] {
            let path = format!("/Users/e2/{rel}");
            assert_eq!(protected_on(mac, &path), None, "{path}");
            assert!(protected_on(Platform::Linux, &format!("/home/dev/{rel}")).is_some(), "{rel} on Linux");
        }
        for rel in [".local/state", ".bitcoin", ".gnome2", ".config/Bitwarden", ".config/google-chrome", ".config/BraveSoftware", ".mozilla"] {
            let dir = format!("/Users/e2/{rel}");
            assert_eq!(holds_protected_on(mac, &dir), None, "{dir}");
            assert_eq!(decide_move_on(mac, &dir, "/Users/e2/w/x", true, Some(&tag()), &Code::UNKNOWN, &[]).would, Verdict::Allow, "{dir}");
            assert_eq!(credential_folder_on(mac, &dir), None, "{dir}");
        }
        assert_eq!(protected_on(mac, "/Users/e2/.config/keepassxc/vault.kdbx"), Some(PASSWORD_STORE));
        for (path, want) in [
            ("/Users/e2/.sparrow/wallets/w", WALLET),
            ("/Users/e2/Monero/wallets/w.keys", WALLET),
            ("/Users/e2/.minikube/client.key", KUBE),
            ("/Users/e2/.config/gh/hosts.yml", GH_HOSTS),
            ("/Users/e2/.local/share/opencode/auth.json", OPENCODE_LOGIN),
        ] {
            assert_eq!(protected_on(mac, path), Some(want), "{path}");
        }
        assert_eq!(holds_protected_on(mac, "/Users/e2/.local"), Some(FOLDER));
    }

    /// R-020 on Linux: the desktop's keyrings, GNOME Keyring's in either of
    /// its folders and KWallet's, are refused to every session, with no
    /// exception or pause, and read by the developer; their folders are
    /// kept from a session's links and moves.
    #[test]
    fn linux_desktop_keyrings_are_refused_to_sessions() {
        let linux = Platform::Linux;
        let (agent, script) = (tag(), AgentTag { kind: AgentKind::InstallScript, ..tag() });
        for rel in [".local/share/keyrings/login.keyring", ".local/share/keyrings/user.keystore", ".gnome2/keyrings/default.keyring", ".local/share/kwalletd/kdewallet.kwl"] {
            let path = format!("/home/dev/{rel}");
            assert_eq!(protected_on(linux, &path), Some(DESKTOP_KEYRING), "{path}");
            assert_eq!((DESKTOP_KEYRING.rule, DESKTOP_KEYRING.tier), ("R-020", Tier::Zero));
            for t in [&agent, &script] {
                let d = decide_open_on(linux, &path, Some(t), &Code::UNKNOWN, &[]);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{path}");
            }
            assert_eq!(decide_open_on(linux, &path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}: the developer");
        }
        for rel in [".local/share/keyrings", ".local/share/keyringsx/login.keyring", ".local/share/applications/x.desktop", ".gnome2/other/x"] {
            assert_eq!(protected_on(linux, &format!("/home/dev/{rel}")), None, "{rel}");
        }
        for rel in [".local/share/keyrings", ".local/share/kwalletd", ".gnome2", ".gnome2/keyrings"] {
            let dir = format!("/home/dev/{rel}");
            assert_eq!(holds_protected_on(linux, &dir), Some(DESKTOP_KEYRING), "{dir}");
            let d = decide_move_on(linux, &dir, "/home/dev/w/moved", true, Some(&agent), &Code::UNKNOWN, &[]);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{dir}");
        }
        assert_eq!(credential_folder_on(linux, "/home/dev/.local/share/keyrings"), Some(DESKTOP_KEYRING));
        assert_eq!(credential_folder_on(linux, "/home/dev/.gnome2"), None);
        let guards = grant::Guards {
            exceptions: &[grant::Exception::restore(
                grant::FileKey { device: 1, inode: 2 },
                grant::Grantee::Session(agent.session.clone()),
                std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            )],
            pause: Some(grant::Pause::until(std::time::SystemTime::now() + std::time::Duration::from_secs(60))),
        };
        let d = grant::decide_open_guarded(Some(DESKTOP_KEYRING), Some(grant::FileKey { device: 1, inode: 2 }), Some(&agent), &Code::UNKNOWN, &[], &guards, std::time::SystemTime::now(), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None), "no exception or pause");
    }

    /// R-019 on Linux: a wallet extension's storage below each Chromium
    /// user data folder in `~/.config`, Brave's channels below its maker's,
    /// and every extension's storage in a Firefox, LibreWolf or Waterfox
    /// profile, refused to every session and read by the developer; only
    /// the folders that lead to them are folders the walk enters,
    /// a browser's own user data and profile folders under R-005.
    #[test]
    fn linux_wallet_extensions_storage_is_refused_to_sessions() {
        let linux = Platform::Linux;
        let c = "/home/dev/.config";
        let ext = "moz-extension+++0b6c1a2e-1d2c-4f0e-9a8b-123456789abc^userContextId=4294967295";
        let (agent, script) = (tag(), AgentTag { kind: AgentKind::InstallScript, ..tag() });
        for (path, want) in [
            (format!("{c}/google-chrome/Default/Local Extension Settings/{METAMASK}/000003.log"), WALLET),
            (format!("{c}/google-chrome-for-testing/Profile 1/IndexedDB/chrome-extension_{METAMASK}_0.indexeddb.leveldb/LOG"), WALLET),
            (format!("{c}/BraveSoftware/Brave-Browser/Default/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/CURRENT"), WALLET),
            (format!("{c}/BraveSoftware/Brave-Browser-Nightly/Default/Local Extension Settings/{METAMASK}/x"), WALLET),
            (format!("{c}/microsoft-edge-dev/Default/Local Extension Settings/{METAMASK}/x"), WALLET),
            (format!("{c}/vivaldi/Local Extension Settings/dmkamcknogkgcdfhhbddcghachkejeap/x"), WALLET),
            (format!("/root/.config/chromium/Default/Local Extension Settings/{METAMASK}/x"), WALLET),
            (format!("/home/dev/.mozilla/firefox/abc.default-release/storage/default/{ext}/idb/x.sqlite"), EXTENSION_STORE),
            (format!("/home/dev/.librewolf/abc/storage/default/{ext}/ls/data.sqlite"), EXTENSION_STORE),
            (format!("/home/dev/.waterfox/abc/storage/default/{ext}/x"), EXTENSION_STORE),
        ] {
            assert_eq!(protected_on(linux, &path), Some(want), "{path}");
            for t in [&agent, &script] {
                let d = decide_open_on(linux, &path, Some(t), &Code::UNKNOWN, &[]);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-019")), "{path}");
            }
            assert_eq!(decide_open_on(linux, &path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}: the developer");
        }
        for path in [
            format!("{c}/google-chrome/Default/Local Extension Settings/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/x"),
            format!("{c}/google-chrome/Default/Extensions/{METAMASK}/1.0_0/manifest.json"),
            format!("{c}/google-chrome/Default/IndexedDB/https_example.com_0.indexeddb.leveldb/LOG"),
            format!("{c}/SomeBrowser/Default/Local Extension Settings/{METAMASK}/x"),
            format!("{c}/bravesoftware/Local Extension Settings/{METAMASK}/x"),
            "/home/dev/.mozilla/firefox/abc/storage/default/https+++example.com/ls/data.sqlite".to_owned(),
            format!("/home/dev/.mozilla/thunderbird/abc/storage/default/{ext}/x"),
            format!("/home/dev/work/.config/google-chrome/Default/Local Extension Settings/{METAMASK}/x"),
            // Not yet: where these builds keep their data is unverified.
            format!("/home/dev/snap/chromium/common/chromium/Default/Local Extension Settings/{METAMASK}/x"),
            format!("/home/dev/.var/app/com.google.Chrome/config/google-chrome/Default/Local Extension Settings/{METAMASK}/x"),
            format!("{c}/mozilla/abc/storage/default/{ext}/x"),
        ] {
            assert_eq!(protected_on(linux, &path), None, "{path}");
        }
        for (dir, want) in [
            (format!("{c}/google-chrome"), BROWSER),
            (format!("{c}/google-chrome/Default"), BROWSER),
            (format!("{c}/google-chrome/Profile 1/IndexedDB"), WALLET),
            (format!("{c}/google-chrome/Default/Local Extension Settings"), WALLET),
            (format!("{c}/google-chrome/Default/Local Extension Settings/{METAMASK}"), WALLET),
            (format!("{c}/BraveSoftware"), WALLET),
            (format!("{c}/BraveSoftware/Brave-Browser"), BROWSER),
            ("/home/dev/.mozilla".to_owned(), EXTENSION_STORE),
            ("/home/dev/.mozilla/firefox".to_owned(), EXTENSION_STORE),
            ("/home/dev/.mozilla/firefox/abc/storage/default".to_owned(), EXTENSION_STORE),
            (format!("/home/dev/.librewolf/abc/storage/default/{ext}"), EXTENSION_STORE),
        ] {
            assert_eq!(holds_protected_on(linux, &dir), Some(want), "{dir}");
        }
        for dir in [
            format!("{c}/google-chrome/Default/Cache"),
            format!("{c}/google-chrome/Default/Extensions"),
            format!("{c}/google-chrome/Default/IndexedDB/https_example.com_0.indexeddb.leveldb"),
            format!("{c}/google-chrome/Default/Local Extension Settings/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "/home/dev/.mozilla/firefox/abc/storage/default/https+++example.com".to_owned(),
            "/home/dev/.mozilla/firefox/abc/cache2".to_owned(),
            "/home/dev/.mozilla/thunderbird".to_owned(),
        ] {
            assert_eq!(holds_protected_on(linux, &dir), None, "{dir}");
        }
        assert_eq!(credential_folder_on(linux, &format!("{c}/google-chrome/Default/Local Extension Settings/{METAMASK}")), Some(WALLET));
        assert_eq!(credential_folder_on(linux, &format!("{c}/google-chrome/Default")), Some(BROWSER), "a profile holds the browser's own stores");
        assert_eq!(credential_folder_on(linux, &format!("{c}/google-chrome/Default/Extensions")), None);
    }

    /// The Keychain's files (R-020): the login keychain is read from a
    /// session only by a Keychain client, by the kind of code it is, and
    /// written by none; the data-protection keychain is read by nothing in a
    /// session, `security` included; their folders may not be moved; and
    /// outside any session nothing changes.
    #[test]
    fn the_keychains_files_are_read_from_a_session_only_by_keychain_clients() {
        let login = "/Users/e2/Library/Keychains/login.keychain-db";
        let keychain_db = "/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/keychain-2.db";
        for (path, want) in [
            (login, LOGIN_KEYCHAIN),
            ("/Users/e2/Library/Keychains/login.keychain", LOGIN_KEYCHAIN),
            ("/Users/e2/Library/Keychains/metadata.keychain-db", LOGIN_KEYCHAIN),
            ("/Users/e2/Library/Keychains/Work.keychain-db", LOGIN_KEYCHAIN),
            (keychain_db, KEYCHAIN_DB),
            ("/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/keychain-2.db-wal", KEYCHAIN_DB),
            ("/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/keychain-2.db-shm", KEYCHAIN_DB),
            ("/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/user.kb", KEYCHAIN_DB),
        ] {
            assert_eq!(protected(path), Some(want), "{path}");
            assert_eq!((want.rule, want.tier), ("R-020", Tier::Zero));
        }
        for path in [
            "/Users/e2/Library/Keychains",
            "/Users/e2/work/Library/Keychains/login.keychain-db",
            "/Library/Keychains/System.keychain",
        ] {
            assert_eq!(protected(path), None, "{path}");
        }
        let cs = consumers();
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        let security = code("com.apple.security", None, true, SSH_CDHASH);
        let helper = code("com.apple.git-credential-osxkeychain", None, true, GIT_CDHASH);
        // Not GH_CDHASH, by which `consumers` binds gh: a bound consumer is
        // no Keychain client.
        let signed_app = code("com.example.notebook", Some("ABCDE12345"), false, GIT_CDHASH);
        let read = |path: &str, t: &AgentTag, c: &Code<'_>| decide_open(path, Some(t), c, &cs);
        for t in [&agent, &script] {
            for c in [security, helper, signed_app] {
                let d = read(login, t, &c);
                assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-020")), "{:?}", c.signing_id);
                // Never written, even by a Keychain client.
                let d = decide_open_access(protected(login), Some(t), &c, &cs, true);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{:?}", c.signing_id);
                // The data-protection keychain, by nothing in a session.
                let d = read(keychain_db, t, &c);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{:?}", c.signing_id);
            }
        }
        // Refused: copiers, interpreters, ad hoc and unsigned code, the
        // agents themselves, and a client that cannot be trusted now.
        let refused = [
            code("com.apple.cp", None, true, SSH_CDHASH),
            code("com.apple.ditto", None, true, SSH_CDHASH),
            code("com.apple.bsdtar", None, true, SSH_CDHASH),
            code("com.apple.b64encode", None, true, SSH_CDHASH),
            code("com.apple.sqlite3", None, true, SSH_CDHASH),
            code("com.apple.iconv", None, true, SSH_CDHASH),
            code("com.apple.curl", None, true, SSH_CDHASH),
            code("com.apple.python3", None, true, SSH_CDHASH),
            code("com.apple.osascript", None, true, SSH_CDHASH),
            code("com.apple.zsh", None, true, SSH_CDHASH),
            code("node", Some("HX7739G8FX"), false, GH_CDHASH),
            code("a.out", None, false, GH_CDHASH),
            code("com.apple.security", None, false, GH_CDHASH),
            Code::UNKNOWN,
            code("com.anthropic.claude-code", Some("Q6L2SF6YDW"), false, GH_CDHASH),
            code("codex", Some("2DC432GLL2"), false, GH_CDHASH),
            Code { agent_own: true, ..code("node", None, false, GIT_CDHASH) },
            Code { dyld_env: true, ..security },
            Code { cs_flags: CS_VALID | CS_DEBUGGED, ..security },
            Code { signing_id: None, ..signed_app },
            // A signed program whose identifier ends in a listed name is
            // taken as that tool.
            code("com.example.mail", Some("ABCDE12345"), false, GH_CDHASH),
        ];
        for c in &refused {
            let d = read(login, &agent, c);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{c:?}");
            assert!(!keychain_client(c, &cs), "{c:?}");
        }
        // No exception or pause uncovers them.
        let guards = grant::Guards {
            exceptions: &[grant::Exception::restore(
                grant::FileKey { device: 1, inode: 2 },
                grant::Grantee::Session(agent.session.clone()),
                std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            )],
            pause: Some(grant::Pause::until(std::time::SystemTime::now() + std::time::Duration::from_secs(60))),
        };
        for path in [login, keychain_db] {
            let d = grant::decide_open_guarded(protected(path), Some(grant::FileKey { device: 1, inode: 2 }), Some(&agent), &refused[0], &cs, &guards, std::time::SystemTime::now(), false);
            assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None), "{path}");
        }
        // Outside any session nothing changes.
        for c in [&refused[0], &refused[11], &security] {
            for path in [login, keychain_db] {
                let d = decide_open(path, None, c, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-020")), "{path}");
                assert_eq!(decide_open_access(protected(path), None, c, &cs, true).would, Verdict::Allow);
            }
        }
        // The folders may not be moved, nor a file in them, nor a link
        // made there, from a session, even by a Keychain client.
        for (dir, want) in [
            ("/Users/e2/Library/Keychains", LOGIN_KEYCHAIN),
            ("/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9", KEYCHAIN_DB),
        ] {
            assert_eq!(holds_protected(dir), Some(want), "{dir}");
            assert_eq!(credential_folder(dir), Some(want), "{dir}");
            let d = decide_move(dir, "/Users/e2/w/k", true, Some(&agent), &security, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{dir}");
            assert_eq!(decide_move(dir, "/Users/e2/w/k", true, None, &security, &cs).would, Verdict::Allow, "{dir}");
        }
        assert_eq!(decide_move(login, "/Users/e2/w/k", false, Some(&agent), &security, &cs).would, Verdict::Deny);
        assert_eq!(decide_rename("/Users/e2/w/k", login, false, Some(&agent), &security, &cs).would, Verdict::Deny);
        assert_eq!(decide_link_in("/Users/e2/Library/Keychains/x", Some(&agent), &security, &cs).would, Verdict::Deny);
        assert_eq!(decide_remove(protected(login), Some(&agent), &security).would, Verdict::Deny);
    }

    /// Of Apple's programs, only its own Keychain clients read
    /// the login keychain from a session, so a copier the lists never named,
    /// such as `compression_tool` or `xmllint`, is refused; of signed
    /// programs, a tool that carries files elsewhere, by its signature or its
    /// name, and any credential's bound consumer are refused, while an
    /// ordinary signed app, and Docker's own Keychain helper, still read it.
    #[test]
    fn only_apples_keychain_clients_and_signed_apps_that_carry_nothing_away_read_the_login_keychain() {
        let login = "/Users/e2/Library/Keychains/login.keychain-db";
        let mut cs = consumers();
        cs.push(Consumer::parse("kubectl:team:ABCDE12345:com.example.kube").unwrap());
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        let allowed = [
            code("com.apple.security", None, true, SSH_CDHASH),
            code("com.apple.git-credential-osxkeychain", None, true, GIT_CDHASH),
            code("com.apple.ssh-add", None, true, SSH_CDHASH),
            // The bound ssh, which reads key passphrases from the keychain
            // with UseKeychain. It echoes a file given as its configuration,
            // but lower-cased, which spoils a keychain; refusing it would
            // break git over SSH from a session.
            code("com.apple.ssh", None, true, SSH_CDHASH),
            code("com.example.notebook", Some("ABCDE12345"), false, GIT_CDHASH),
            code("docker-credential-osxkeychain", Some("9BNSXJN65R"), false, GIT_CDHASH),
        ];
        let refused = [
            // Apple programs not on the list, copiers among them.
            code("com.apple.compression_tool", None, true, SSH_CDHASH),
            code("com.apple.xmllint", None, true, SSH_CDHASH),
            code("com.apple.pkgbuild", None, true, SSH_CDHASH),
            code("com.apple.m4", None, true, SSH_CDHASH),
            code("com.apple.Keychain-Access", None, true, SSH_CDHASH),
            // Apple's git and curl, bound consumers that are no Keychain
            // clients.
            code("com.apple.git", None, true, GIT_CDHASH),
            code("com.apple.curl", None, true, GIT_CDHASH),
            // Uploaders, by team and identifier.
            code("gh", Some("VEKTX9H2N7"), false, GIT_CDHASH),
            code("7d7ae5-aws", Some("94KV3E626L"), false, GIT_CDHASH),
            code("docker", Some("9BNSXJN65R"), false, GIT_CDHASH),
            code("kubectl", Some("9BNSXJN65R"), false, GIT_CDHASH),
            code("terraform", Some("D38WU7D763"), false, GIT_CDHASH),
            // Uploaders by name, whoever signs them.
            code("rclone", Some("ABCDE12345"), false, GIT_CDHASH),
            code("com.example.gcloud", Some("ABCDE12345"), false, GIT_CDHASH),
            code("gsutil", Some("ABCDE12345"), false, GIT_CDHASH),
            code("az", Some("ABCDE12345"), false, GIT_CDHASH),
            code("com.example.aws", Some("ABCDE12345"), false, GIT_CDHASH),
            // Bound consumers, by any identity.
            code("com.example.kube", Some("ABCDE12345"), false, GIT_CDHASH),
            code("com.example.anything", Some("ABCDE12345"), false, GH_CDHASH),
        ];
        for t in [&agent, &script] {
            for c in &allowed {
                let d = decide_open(login, Some(t), c, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-020")), "{c:?}");
                assert!(keychain_client(c, &cs), "{c:?}");
            }
            for c in &refused {
                let d = decide_open(login, Some(t), c, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")), "{c:?}");
                assert!(!keychain_client(c, &cs), "{c:?}");
                // The developer's own run of each is untouched.
                assert_eq!(decide_open(login, None, c, &cs).would, Verdict::Allow, "{c:?}");
            }
        }
        // An allowed client started with a DYLD_ variable, or whose
        // signature cannot be trusted now, is none.
        for c in [Code { dyld_env: true, ..allowed[0] }, Code { cs_flags: CS_VALID | CS_DEBUGGED, ..allowed[3] }] {
            assert!(!keychain_client(&c, &cs), "{c:?}");
        }
        for name in ["gh", "aws", "docker", "kubectl", "gcloud", "gsutil", "az", "rclone", "terraform"] {
            assert!(grant::uploader(&grant::known_as(Some(name), None)), "{name}");
        }
        assert!(!grant::uploader(&grant::known_as(None, Some("docker-credential-osxkeychain"))));
    }

    /// Every file directly in `~/Library/Keychains` is of the login
    /// keychain's class, so a keychain's safe-save copy, other `*.keychain`
    /// files and the lock files are read from a session only by a Keychain
    /// client and written by none; the folder named by a UUID, and what is
    /// in it, stay refused to all.
    #[test]
    fn every_file_directly_in_the_keychains_folder_is_a_keychain_file() {
        let cs = consumers();
        let agent = tag();
        let security = code("com.apple.security", None, true, SSH_CDHASH);
        let cp = code("com.apple.cp", None, true, SSH_CDHASH);
        for path in [
            "/Users/e2/Library/Keychains/login.keychain-db.sb-1234",
            "/Users/e2/Library/Keychains/login.keychain-db.sb-4e2c0a1f-Ab12Cd",
            "/Users/e2/Library/Keychains/Work.keychain",
            "/Users/e2/Library/Keychains/.fl1A2B3C4D",
            "/Users/e2/Library/Keychains/anything",
        ] {
            assert_eq!(protected(path), Some(LOGIN_KEYCHAIN), "{path}");
            assert_eq!(decide_open(path, Some(&agent), &security, &cs).would, Verdict::Allow, "{path}");
            assert_eq!(decide_open(path, Some(&agent), &cp, &cs).would, Verdict::Deny, "{path}");
            assert_eq!(decide_open_access(protected(path), Some(&agent), &security, &cs, true).would, Verdict::Deny, "{path}");
            assert_eq!(decide_open(path, None, &cp, &cs).would, Verdict::Allow, "{path}");
        }
        let uuid = "/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9";
        let inside = format!("{uuid}/keychain-2.db");
        assert_eq!((protected(uuid), holds_protected(uuid)), (None, Some(KEYCHAIN_DB)), "the folder, as before");
        assert_eq!(protected(&inside), Some(KEYCHAIN_DB));
        assert_eq!(decide_open(&inside, Some(&agent), &security, &cs).would, Verdict::Deny);
        let d = decide_move(uuid, "/Users/e2/w/k", true, Some(&agent), &security, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-020")));
        // Spelt with a letter APFS folds, a keychain is still one.
        assert_eq!(protected("/Users/e2/Library/Keychainſ/login.keychain-db"), Some(LOGIN_KEYCHAIN));
    }

    /// The Google Cloud CLI's older per-account credentials, the Azure CLI's
    /// service principal secrets, and every kubeconfig directly in
    /// `~/.kube`, whatever its name, but for kubectl's caches and lock.
    #[test]
    fn more_cloud_and_cluster_credentials_are_protected() {
        for (path, want) in [
            ("/Users/e2/.config/gcloud/legacy_credentials/dev@example.com/adc.json", GCLOUD),
            ("/Users/e2/.config/gcloud/legacy_credentials/dev@example.com/.boto", GCLOUD),
            ("/Users/e2/.azure/service_principal_entries.json", AZURE),
            ("/Users/e2/.azure/service_principal_entries.bin", AZURE),
            ("/Users/e2/.kube/prod.yaml", KUBE),
            ("/Users/e2/.kube/config.bak", KUBE),
        ] {
            assert_eq!(protected(path), Some(want), "{path}");
        }
        for path in [
            "/Users/e2/.kube/config.lock",
            "/Users/e2/.kube/cache",
            "/Users/e2/.kube/http-cache",
            "/Users/e2/.kube/http-cache/0a1b2c",
            // A kubeconfig in a folder inside ~/.kube, or anywhere else.
            "/Users/e2/.kube/clusters/prod.yaml",
            "/Users/e2/work/kubeconfig.yaml",
            "/Users/e2/.config/gcloud/legacy_credentials/dev@example.com/other.txt",
            "/Users/e2/.config/gcloud/legacy_credentials/adc.json",
            "/Users/e2/.azure/service_principal_entries",
        ] {
            assert_eq!(protected(path), None, "{path}");
        }
        // The folders that hold the older credentials may not be moved from a
        // session; a link may not be made in an account's own.
        for dir in ["/Users/e2/.config/gcloud/legacy_credentials", "/Users/e2/.config/gcloud/legacy_credentials/dev@example.com"] {
            assert_eq!(holds_protected(dir), Some(GCLOUD), "{dir}");
        }
        assert_eq!(credential_folder("/Users/e2/.config/gcloud/legacy_credentials/dev@example.com"), Some(GCLOUD));
        assert_eq!(credential_folder("/Users/e2/.config/gcloud/legacy_credentials"), None);
        let t = tag();
        let d = decide_open("/Users/e2/.kube/prod.yaml", Some(&t), &Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-015")));
        let kubectl = Consumer::parse(&format!("kubectl:cdhash:{GH_CDHASH}")).unwrap();
        let d = decide_open("/Users/e2/.kube/prod.yaml", Some(&t), &code("a.out", None, false, GH_CDHASH), &[kubectl]);
        assert_eq!(d.would, Verdict::Allow, "kubectl reads every kubeconfig beside its own");
    }

    /// Each agent's own login token is read from a session only by that
    /// agent, by its signature: Codex in its own session reads its own, and
    /// nothing else in any session does. The Copilot editor plugins' tokens
    /// have no reader, so every session is refused; so is every signed
    /// program's read of Gemini CLI's, which only its own process reads
    /// (`a_script_agents_login_is_read_only_by_its_own_process`).
    #[test]
    fn each_agents_token_is_readable_only_by_that_agent() {
        for (path, want) in [
            ("/Users/e2/.codex/auth.json", CODEX_LOGIN),
            ("/Users/e2/.claude/.credentials.json", CLAUDE_LOGIN),
            ("/Users/e2/.gemini/oauth_creds.json", GEMINI_LOGIN),
            ("/Users/e2/.gemini/gemini-credentials.json", GEMINI_LOGIN),
            ("/Users/e2/.gemini/mcp-oauth-tokens.json", GEMINI_LOGIN),
            ("/Users/e2/.gemini/a2a-oauth-tokens.json", GEMINI_LOGIN),
            ("/Users/e2/.config/github-copilot/hosts.json", COPILOT_LOGIN),
            ("/Users/e2/.config/github-copilot/apps.json", COPILOT_LOGIN),
            ("/Users/e2/.copilot/config.json", COPILOT_CLI_LOGIN),
            ("/Users/e2/.copilot/providers.json", COPILOT_CLI_LOGIN),
            ("/Users/e2/.copilot/mcp-oauth-config/github.json", COPILOT_CLI_LOGIN),
            ("/Users/e2/.copilot/mcp-secrets/server/token", COPILOT_CLI_LOGIN),
            ("/Users/e2/.local/share/opencode/auth.json", OPENCODE_LOGIN),
            ("/Users/e2/.local/share/opencode/mcp-auth.json", OPENCODE_LOGIN),
            ("/Users/e2/.aider/oauth-keys.env", AIDER_LOGIN),
            ("/Users/e2/Library/Application Support/kiro-cli/data.sqlite3", KIRO_LOGIN),
            ("/Users/e2/Library/Application Support/kiro-cli/data.sqlite3-wal", KIRO_LOGIN),
            ("/Users/e2/Library/Application Support/amazon-q/data.sqlite3", KIRO_LOGIN),
            ("/Users/e2/.kiro/secrets.json", KIRO_LOGIN),
            ("/Users/e2/.aws/amazonq/mcp.json", KIRO_LOGIN),
            ("/Users/e2/.cline/data/secrets.json", CLINE_LOGIN),
            ("/Users/e2/.cline/data/settings/providers.json", CLINE_LOGIN),
            ("/Users/e2/.cline/data/settings/cline_mcp_settings.json", CLINE_LOGIN),
            ("/Users/e2/.cline/data/db/connectors.db", CLINE_LOGIN),
            ("/Users/e2/.openclaw/state/openclaw.sqlite", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/state/openclaw.sqlite-wal", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/agents/main/agent/openclaw-agent.sqlite", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/agents/main/agent/auth-profiles.json", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/credentials/whatsapp/default/creds.json", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/openclaw-id/gateway-v2.key", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/secrets.json", OPENCLAW_LOGIN),
            ("/Users/e2/.CODEX/Auth.json", CODEX_LOGIN),
        ] {
            assert_eq!(protected(path), Some(want), "{path}");
            assert_eq!((want.rule, want.tier), ("R-011", Tier::One));
        }
        for path in [
            "/Users/e2/.codex/config.toml",
            "/Users/e2/.codex/sessions/2026/11/20/rollout.jsonl",
            "/Users/e2/.claude/settings.json",
            "/Users/e2/.claude.json",
            "/Users/e2/.gemini/settings.json",
            "/Users/e2/.gemini/google_accounts.json",
            "/Users/e2/.gemini/tmp/x/chats/session.json",
            "/Users/e2/work/.codex/auth.json",
            "/Users/e2/.config/github-copilot/versions.json",
            "/Users/e2/.copilot/session-state/x.json",
            "/Users/e2/.copilot/mcp-config.json",
            "/Users/e2/.copilot/mcp-secrets",
            "/Users/e2/.local/share/opencode/storage/session.json",
            "/Users/e2/.local/share/claude/versions/2.1.327",
            "/Users/e2/.aider/caches/x",
            "/Users/e2/work/.aider/oauth-keys.env",
            "/Users/e2/.aider.conf.yml",
            "/Users/e2/work/.env",
            // What each new agent keeps beside its login, and a project's own.
            "/Users/e2/.kiro/settings/mcp.json",
            "/Users/e2/.kiro/steering/product.md",
            "/Users/e2/Library/Application Support/kiro-cli/history",
            "/Users/e2/work/.kiro/secrets.json",
            "/Users/e2/work/.amazonq/mcp.json",
            "/Users/e2/.cline/data/tasks/1/ui_messages.json",
            "/Users/e2/.cline/data/settings/global-settings.json",
            "/Users/e2/work/.cline/data/secrets.json",
            "/Users/e2/.openclaw/openclaw.json",
            "/Users/e2/.openclaw/workspace/AGENTS.md",
            "/Users/e2/.openclaw/agents/main/sessions/sessions.json",
            "/Users/e2/work/openclaw/state/openclaw.sqlite",
        ] {
            assert_eq!(protected(path), None, "{path}");
        }
        // Every consumer configured, none of which may read an agent's login.
        let cs = consumers();
        assert!(Consumer::parse("codex:team:2DC432GLL2:codex").is_err(), "a login is its agent's, never a consumer's");
        let session = |kind| AgentTag { kind, ..tag() };
        let codex = code("codex", Some("2DC432GLL2"), false, GH_CDHASH);
        let claude = code("com.anthropic.claude-code", Some("Q6L2SF6YDW"), false, GIT_CDHASH);
        let cat = code("com.apple.cat", None, true, SSH_CDHASH);
        let open = |path: &str, kind, c: &Code<'_>| decide_open(path, Some(&session(kind)), c, &cs).would;
        // Codex, in its own session, reads its own token, and that is no
        // decision worth a record.
        let d = decide_open("/Users/e2/.codex/auth.json", Some(&session(AgentKind::Codex)), &codex, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Allow, None));
        // So does Codex run as a subagent in Claude Code's session.
        assert_eq!(open("/Users/e2/.codex/auth.json", AgentKind::ClaudeCode, &codex), Verdict::Allow);
        // Not under a debugger.
        let debugged = Code { cs_flags: CS_VALID | CS_DEBUGGED, ..codex };
        assert_eq!(open("/Users/e2/.codex/auth.json", AgentKind::Codex, &debugged), Verdict::Deny);
        // Any other program, in its session or another's, does not.
        assert_eq!(open("/Users/e2/.codex/auth.json", AgentKind::Codex, &cat), Verdict::Deny);
        assert_eq!(open("/Users/e2/.codex/auth.json", AgentKind::ClaudeCode, &cat), Verdict::Deny);
        assert_eq!(open("/Users/e2/.codex/auth.json", AgentKind::ClaudeCode, &claude), Verdict::Deny);
        assert_eq!(open("/Users/e2/.claude/.credentials.json", AgentKind::Codex, &codex), Verdict::Deny);
        assert_eq!(open("/Users/e2/.claude/.credentials.json", AgentKind::ClaudeCode, &claude), Verdict::Allow);
        // An ad hoc copy claiming Codex's identifier is not Codex.
        assert_eq!(open("/Users/e2/.codex/auth.json", AgentKind::Codex, &code("codex", None, false, GH_CDHASH)), Verdict::Deny);
        for path in ["/Users/e2/.gemini/oauth_creds.json", "/Users/e2/.config/github-copilot/hosts.json"] {
            for c in [&codex, &claude, &cat] {
                assert_eq!(open(path, AgentKind::ClaudeCode, c), Verdict::Deny, "{path}");
            }
        }
        // The developer reads any of them.
        assert_eq!(decide_open("/Users/e2/.gemini/oauth_creds.json", None, &cat, &cs).would, Verdict::Allow);
        // Codex may rewrite its token by rename; nothing in a session may
        // move an agent's folder, the agent itself aside.
        let mv = |s: &str, d: &str, dir, c: &Code<'_>| decide_move(s, d, dir, Some(&session(AgentKind::Codex)), c, &cs).would;
        assert_eq!(mv("/Users/e2/.codex/auth.json.tmp", "/Users/e2/.codex/auth.json", false, &codex), Verdict::Allow);
        assert_eq!(mv("/Users/e2/.codex/auth.json.tmp", "/Users/e2/.codex/auth.json", false, &cat), Verdict::Deny);
        assert_eq!(mv("/Users/e2/.codex", "/Users/e2/w/c", true, &cat), Verdict::Deny);
        assert_eq!(mv("/Users/e2/.codex/sessions", "/Users/e2/.codex/old", true, &cat), Verdict::Allow);
        for (dir, want) in [
            ("/Users/e2/.codex", CODEX_LOGIN),
            ("/Users/e2/.claude", CLAUDE_LOGIN),
            ("/Users/e2/.gemini", GEMINI_LOGIN),
            ("/Users/e2/.config/github-copilot", COPILOT_LOGIN),
            ("/Users/e2/.copilot", COPILOT_CLI_LOGIN),
            ("/Users/e2/.copilot/mcp-oauth-config", COPILOT_CLI_LOGIN),
            ("/Users/e2/.copilot/mcp-secrets/server", COPILOT_CLI_LOGIN),
            ("/Users/e2/.local/share/opencode", OPENCODE_LOGIN),
            ("/Users/e2/.local/share", FOLDER),
            ("/Users/e2/.local", FOLDER),
            ("/Users/e2/.aider", AIDER_LOGIN),
            ("/Users/e2/.kiro", KIRO_LOGIN),
            ("/Users/e2/.aws/amazonq", KIRO_LOGIN),
            ("/Users/e2/Library/Application Support/kiro-cli", KIRO_LOGIN),
            ("/Users/e2/.cline", CLINE_LOGIN),
            ("/Users/e2/.cline/data/settings", CLINE_LOGIN),
            ("/Users/e2/.openclaw", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/agents/main/agent", OPENCLAW_LOGIN),
            ("/Users/e2/.openclaw/credentials/whatsapp", OPENCLAW_LOGIN),
        ] {
            assert_eq!(holds_protected(dir), Some(want), "{dir}");
        }
    }

    const GEMINI_FILES: [&str; 4] = [
        "/Users/e2/.gemini/oauth_creds.json",
        "/Users/e2/.gemini/gemini-credentials.json",
        "/Users/e2/.gemini/mcp-oauth-tokens.json",
        "/Users/e2/.gemini/a2a-oauth-tokens.json",
    ];
    const AIDER_FILE: &str = "/Users/e2/.aider/oauth-keys.env";
    const UNSIGNED: [(&str, AgentKind); 6] = [
        ("/Users/e2/Library/Application Support/kiro-cli/data.sqlite3", AgentKind::KiroCli),
        ("/Users/e2/Library/Application Support/amazon-q/data.sqlite3", AgentKind::KiroCli),
        ("/Users/e2/.aws/amazonq/mcp.json", AgentKind::KiroCli),
        ("/Users/e2/.cline/data/settings/providers.json", AgentKind::Cline),
        ("/Users/e2/.openclaw/state/openclaw.sqlite", AgentKind::OpenClaw),
        ("/Users/e2/.openclaw/agents/main/agent/openclaw-agent.sqlite", AgentKind::OpenClaw),
    ];

    /// The logins of the agents known by no signature are read from a session only by the
    /// agent's own process, in a session of its own: not by any other
    /// process there, whatever its signature, not by the agent's own
    /// process of another kind or in another agent's session, and not by
    /// a signed agent. Outside any session nothing changes.
    #[test]
    fn a_script_agents_login_is_read_only_by_its_own_process() {
        let cs = consumers();
        let session = |kind| AgentTag { kind, ..tag() };
        let node = code("node", None, false, GIT_CDHASH);
        let python = code("python3.13", None, false, GH_CDHASH);
        let others = [
            node,
            python,
            code("com.apple.sh", None, true, SSH_CDHASH),
            code("com.apple.cat", None, true, GH_CDHASH),
            code("codex", Some("2DC432GLL2"), false, GH_CDHASH),
        ];
        let open = |path: &str, kind, c: &Code<'_>| decide_open(path, Some(&session(kind)), c, &cs);
        for (path, owner, own) in GEMINI_FILES
            .iter()
            .map(|p| (*p, AgentKind::GeminiCli, Code { agent_own: true, ..node }))
            .chain([(AIDER_FILE, AgentKind::Aider, Code { agent_own: true, ..python })])
            .chain(UNSIGNED.map(|(p, kind)| (p, kind, Code { agent_own: true, ..node })))
        {
            let d = open(path, owner, &own);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}: the agent's own process");
            for c in &others {
                let d = open(path, owner, c);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-011")), "{path}: {:?} in its session", c.signing_id);
            }
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::OpenCode, AgentKind::CopilotCli, AgentKind::InstallScript, AgentKind::SelfTest] {
                assert_eq!(open(path, kind, &own).would, Verdict::Deny, "{path}: in a {kind:?} session");
            }
            let other_script = if owner == AgentKind::Aider { AgentKind::GeminiCli } else { AgentKind::Aider };
            assert_eq!(open(path, other_script, &own).would, Verdict::Deny, "{path}: another script agent's own process");
            let d = decide_open(path, None, &node, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-011")), "{path}: the developer");
        }
        // The agent's own process reads no other agent's login.
        let gemini = Code { agent_own: true, ..node };
        for path in ["/Users/e2/.codex/auth.json", "/Users/e2/.config/github-copilot/hosts.json", "/Users/e2/.copilot/config.json", "/Users/e2/.aws/credentials"] {
            assert_eq!(open(path, AgentKind::GeminiCli, &gemini).would, Verdict::Deny, "{path}");
        }
    }

    /// OpenCode and Copilot CLI read their own logins by their signatures,
    /// in any session, as Codex does; a program with the same team but
    /// another identifier (GitHub's `gh` for Copilot CLI), an ad hoc copy,
    /// one under a debugger, and every other program are refused. Copilot
    /// CLI does not read the editor plugins' token.
    #[test]
    fn opencode_and_copilot_cli_read_their_own_logins_by_their_signatures() {
        let cs = consumers();
        let session = |kind| AgentTag { kind, ..tag() };
        let opencode = code("opencode", Some("5NZ4Q7NXJ4"), false, GH_CDHASH);
        let copilot = code("copilot", Some("VEKTX9H2N7"), false, GIT_CDHASH);
        let gh = code("gh", Some("VEKTX9H2N7"), false, SSH_CDHASH);
        let open = |path: &str, kind, c: &Code<'_>| decide_open(path, Some(&session(kind)), c, &cs);
        let cases = [
            ("/Users/e2/.local/share/opencode/auth.json", AgentKind::OpenCode, opencode),
            ("/Users/e2/.local/share/opencode/mcp-auth.json", AgentKind::OpenCode, opencode),
            ("/Users/e2/.copilot/config.json", AgentKind::CopilotCli, copilot),
            ("/Users/e2/.copilot/providers.json", AgentKind::CopilotCli, copilot),
            ("/Users/e2/.copilot/mcp-oauth-config/server.json", AgentKind::CopilotCli, copilot),
            ("/Users/e2/.copilot/mcp-secrets/server/token", AgentKind::CopilotCli, copilot),
        ];
        for (path, kind, owner) in cases {
            let d = open(path, kind, &owner);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}");
            assert_eq!(open(path, AgentKind::ClaudeCode, &owner).would, Verdict::Allow, "{path}: run inside another agent's session");
            let forged = [
                Code { team_id: None, ..owner },
                Code { cs_flags: CS_VALID | CS_DEBUGGED, ..owner },
                Code { agent_own: true, ..code("node", None, false, GIT_CDHASH) },
                gh,
                code("com.apple.cat", None, true, SSH_CDHASH),
            ];
            for c in &forged {
                let d = open(path, kind, c);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-011")), "{path}: {c:?}");
            }
        }
        assert_eq!(open("/Users/e2/.local/share/opencode/auth.json", AgentKind::OpenCode, &copilot).would, Verdict::Deny);
        assert_eq!(open("/Users/e2/.copilot/config.json", AgentKind::CopilotCli, &opencode).would, Verdict::Deny);
        assert_eq!(open("/Users/e2/.config/github-copilot/hosts.json", AgentKind::CopilotCli, &copilot).would, Verdict::Deny);
    }

    /// Each agent renews its own login: by writing it, and by renaming a
    /// new file over it. A script agent's own process may do only that: not
    /// rename the login away, link, clone or exchange it, or move its
    /// folder. Every other process in the session is refused all of them.
    /// A create is judged by no credential rule.
    #[test]
    fn an_agent_renews_its_own_login_and_nothing_else_may() {
        let cs = consumers();
        let session = |kind| AgentTag { kind, ..tag() };
        let node = code("node", None, false, GIT_CDHASH);
        let gemini = Code { agent_own: true, ..node };
        let aider = Code { agent_own: true, ..code("python3.13", None, false, GH_CDHASH) };
        let opencode = code("opencode", Some("5NZ4Q7NXJ4"), false, GH_CDHASH);
        let copilot = code("copilot", Some("VEKTX9H2N7"), false, GIT_CDHASH);
        let gh = code("gh", Some("VEKTX9H2N7"), false, SSH_CDHASH);
        let renewals = [
            (GEMINI_FILES[0], AgentKind::GeminiCli, gemini),
            (GEMINI_FILES[3], AgentKind::GeminiCli, gemini),
            (AIDER_FILE, AgentKind::Aider, aider),
            (UNSIGNED[0].0, AgentKind::KiroCli, gemini),
            (UNSIGNED[3].0, AgentKind::Cline, gemini),
            (UNSIGNED[4].0, AgentKind::OpenClaw, gemini),
            ("/Users/e2/.local/share/opencode/auth.json", AgentKind::OpenCode, opencode),
            ("/Users/e2/.copilot/config.json", AgentKind::CopilotCli, copilot),
            ("/Users/e2/.copilot/mcp-secrets/server/token", AgentKind::CopilotCli, copilot),
        ];
        for (path, kind, owner) in renewals {
            let t = session(kind);
            let p = protected(path);
            let tmp = format!("{path}.tmp-1234");
            let d = decide_open_access(p, Some(&t), &owner, &cs, true);
            assert_eq!((d.would, d.reason), (Verdict::Allow, "the agent's own login, rewritten by the agent itself"), "{path}");
            assert_eq!(decide_rename(&tmp, path, false, Some(&t), &owner, &cs).would, Verdict::Allow, "{path}: renamed over");
            for c in [node, gh, code("com.apple.cat", None, true, SSH_CDHASH)] {
                assert_eq!(decide_open_access(p, Some(&t), &c, &cs, true).would, Verdict::Deny, "{path}: written by {c:?}");
                let d = decide_rename(&tmp, path, false, Some(&t), &c, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-011")), "{path}: renamed over by {c:?}");
            }
            // The developer's own write and rename are untouched.
            assert_eq!(decide_open_access(p, None, &node, &cs, true).would, Verdict::Allow);
            assert_eq!(decide_rename(&tmp, path, false, None, &node, &cs).would, Verdict::Allow);
            assert!(persist::planted(path).is_none(), "{path}: a create is no persistence");
        }
        // A script agent's own process: in another agent's session, onto
        // another agent's login, from another credential, away from its
        // own login, a link, clone or exchange, or its folder, is refused.
        let gemini_at = |s: &str, d: &str, dir: bool, kind| decide_rename(s, d, dir, Some(&session(kind)), &gemini, &cs).would;
        let login = GEMINI_FILES[0];
        assert_eq!(gemini_at("/Users/e2/.gemini/x.tmp", login, false, AgentKind::ClaudeCode), Verdict::Deny);
        assert_eq!(gemini_at("/Users/e2/.gemini/x.tmp", AIDER_FILE, false, AgentKind::GeminiCli), Verdict::Deny);
        assert_eq!(gemini_at("/Users/e2/.aws/credentials", login, false, AgentKind::GeminiCli), Verdict::Deny);
        assert_eq!(gemini_at(login, "/Users/e2/w/creds.json", false, AgentKind::GeminiCli), Verdict::Deny);
        assert_eq!(gemini_at(GEMINI_FILES[1], login, false, AgentKind::GeminiCli), Verdict::Allow, "between its own");
        assert_eq!(gemini_at("/Users/e2/.gemini", "/Users/e2/w/g", true, AgentKind::GeminiCli), Verdict::Deny);
        assert_eq!(gemini_at("/Users/e2/w/dir", "/Users/e2/.gemini/oauth_creds.json", true, AgentKind::GeminiCli), Verdict::Deny);
        let t = session(AgentKind::GeminiCli);
        for (s, d) in [("/Users/e2/.gemini/x.tmp", login), (login, "/Users/e2/w/x")] {
            assert_eq!(decide_move(s, d, false, Some(&t), &gemini, &cs).would, Verdict::Deny, "a link, clone or exchange: {s} -> {d}");
        }
        let aider_at = |s: &str, d: &str, dir: bool| decide_rename(s, d, dir, Some(&session(AgentKind::Aider)), &aider, &cs).would;
        assert_eq!(aider_at("/Users/e2/.aider", "/Users/e2/w/a", true), Verdict::Deny);
        assert_eq!(aider_at(AIDER_FILE, "/Users/e2/w/k.env", false), Verdict::Deny);
        // OpenCode's and Copilot CLI's folders, and the folders above
        // OpenCode's, may not be moved by any other program.
        for dir in ["/Users/e2/.local/share/opencode", "/Users/e2/.local/share", "/Users/e2/.local", "/Users/e2/.copilot", "/Users/e2/.copilot/mcp-secrets"] {
            for kind in [AgentKind::OpenCode, AgentKind::CopilotCli, AgentKind::GeminiCli] {
                assert_eq!(decide_rename(dir, "/Users/e2/w/d", true, Some(&session(kind)), &gemini, &cs).would, Verdict::Deny, "{dir}");
                assert_eq!(decide_rename(dir, "/Users/e2/w/d", true, Some(&session(kind)), &gh, &cs).would, Verdict::Deny, "{dir}");
            }
        }
    }

    #[test]
    fn protected_files() {
        for (path, want) in [
            ("/Users/e2/.aws/credentials", AWS),
            ("/Users/e2/.aws/config", AWS),
            ("/Users/e2/.aws/sso/cache/abc.json", AWS),
            ("/Users/e2/.ssh/id_ed25519", SSH),
            ("/Users/e2/.ssh/deploy_key", SSH),
            ("/Users/e2/.ssh/keys/work", SSH),
            ("/Users/e2/.npmrc", NPMRC),
            ("/Users/e2/.config/gh/hosts.yml", GH_HOSTS),
            ("/Users/e2/.git-credentials", GIT_CREDENTIALS),
            ("/Users/e2/.config/git/credentials", GIT_CREDENTIALS),
            ("/Users/e2/Library/Application Support/Google/Chrome/Default/Cookies", BROWSER),
            ("/Users/e2/Library/Application Support/Google/Chrome/Profile 1/Network/Cookies", BROWSER),
            ("/Users/e2/Library/Application Support/Google/Chrome/Default/Login Data", BROWSER),
            ("/Users/e2/Library/Application Support/Firefox/Profiles/x.default/logins.json", BROWSER),
            ("/Users/e2/Library/Cookies/Cookies.binarycookies", BROWSER),
        ] {
            assert_eq!(protected(path), Some(want), "{path}");
        }
    }

    #[test]
    fn neighbours_are_not_protected() {
        for path in [
            "/Users/e2/.aws",
            "/Users/e2/.ssh",
            "/Users/e2/.ssh/id_ed25519.pub",
            "/Users/e2/.ssh/known_hosts",
            "/Users/e2/.ssh/config",
            "/Users/e2/.ssh/config.d/github",
            "/Users/e2/.ssh/authorized_keys",
            "/Users/e2/.ssh/authorized_keys2",
            "/Users/e2/.ssh/allowed_signers",
            // apfsd opening ssh-agent's socket folder.
            "/Users/admin/.ssh/agent",
            "/Users/admin/.ssh/agent/s.tvFkULa2Qf.sshd.1mIh4ioiAf",
            "/Users/e2/.npmrc.example",
            "/Users/e2/project/.npmrc",
            "/Users/e2/.config/gh/config.yml",
            "/Users/e2/.config/git/config",
            "/Users/e2/.config/git/ignore",
            "/Users/e2/Library/Application Support/Google/Chrome/Default/Preferences",
            "/Users/e2/Library/Application Support/Google/Chrome/Default/Bookmarks",
            "/Users/e2/Library/Application Support/Firefox/Profiles/x.default/prefs.js",
            "/Users/e2/Library/Application Support/SomeApp/Cookies",
            "/Users/e2/notes/aws/credentials.md",
            "/tmp/.aws/credentials",
            "/private/var/rootx/.aws/credentials",
            ".aws/credentials",
        ] {
            assert_eq!(protected(path), None, "{path}");
        }
    }

    /// The one hard link in `~/.ssh` that is no way to a credential, by both its
    /// ends.
    #[test]
    fn the_old_known_hosts_is_kept_by_a_link_of_its_own_file_alone() {
        let (from, to) = ("/Users/e2/.ssh/known_hosts", "/Users/e2/.ssh/known_hosts.old");
        assert!(keeps_known_hosts(from, to) && keeps_known_hosts("/Users/e2/.ssh/./known_hosts", "/users/E2/.SSH/known_hosts.old"));
        for (a, b) in [
            (to, from),
            (from, from),
            (from, "/Users/e2/.ssh/known_hosts.bak"),
            (from, "/Users/e2/.ssh/known_hosts.AbCdEf1234"),
            (from, "/Users/e2/.ssh/id_ed25519"),
            (from, "/Users/e2/.ssh/keys/known_hosts.old"),
            (from, "/Users/e2/.aws/known_hosts.old"),
            (from, "/Users/e2/known_hosts.old"),
            (from, "/Users/dev/.ssh/known_hosts.old"),
            (from, "known_hosts.old"),
            (from, "/"),
            ("/Users/e2/.ssh/id_ed25519", to),
            ("/Users/e2/.ssh/known_hosts2", to),
            ("/Users/e2/.ssh/known_hosts.AbCdEf1234", to),
            ("/Users/e2/.ssh/keys/known_hosts", "/Users/e2/.ssh/keys/known_hosts.old"),
            ("/private/tmp/known_hosts", "/private/tmp/known_hosts.old"),
            ("/private/tmp/.ssh/known_hosts", "/private/tmp/.ssh/known_hosts.old"),
        ] {
            assert!(!keeps_known_hosts(a, b), "{a} at {b}");
        }
    }

    /// What OpenSSH writes a new `known_hosts` under is no key, by that name
    /// alone, right in `~/.ssh`; any other name beside it is still one, a
    /// file under that name from before is, and so is a key moved to it.
    #[test]
    fn a_new_known_hosts_is_no_key_and_a_key_under_its_name_is() {
        for platform in [Platform::MacOs, Platform::Linux] {
            let home = if platform == Platform::MacOs { "/Users/e2" } else { "/home/e2" };
            for name in [
                "known_hosts.key", "known_hosts.bak", "known_hosts.AbCdEf123", "known_hosts.AbCdEf123456", "known_hosts.AbCdEf-234", "known_hosts.AbCdEf12.4",
                "known_hosts.\u{e9}bCdEf12", "known_hosts2.AbCdEf1234", "id_ed25519.AbCdEf1234", "known_hosts.AbCdEf1234/id", "keys/known_hosts.AbCdEf1234",
            ] {
                assert_eq!(protected_on(platform, &format!("{home}/.ssh/{name}")), Some(SSH), "{name}");
            }
            for name in ["known_hosts.AbCdEf1234", "known_hosts.AbCdEf12345"] {
                let p = format!("{home}/.ssh/{name}");
                assert_eq!((protected_on(platform, &p), protected_file_on(platform, &p)), (None, Some(SSH)), "{name}");
                let onto = |from: &str| decide_move_on(platform, from, &format!("{home}/.ssh/known_hosts"), false, Some(&tag()), &Code::UNKNOWN, &[]).would;
                assert_eq!((onto(&p), onto(&format!("{home}/.ssh/id_ed25519"))), (Verdict::Allow, Verdict::Deny));
                let key = decide_move_on(platform, &format!("{home}/.ssh/id_ed25519"), &p, false, Some(&tag()), &Code::UNKNOWN, &[]);
                assert_eq!((key.would, key.rule), (Verdict::Deny, Some("R-002")), "a key given the name");
            }
            assert_eq!(protected_file_on(platform, &format!("{home}/.ssh/known_hosts")), None);
        }
        let mut ix = Index::default();
        let key = "/Users/e2/.ssh/known_hosts.AbCdEf1234";
        ix.note(1, 7, SSH, "/Users/e2/.ssh/id_ed25519");
        assert_eq!(ix.recognise(1, 7, key).map(|(p, at)| (p, protected_file(&at))), Some((SSH, Some(SSH))), "the developer's key moved there");
        assert_eq!(ix.recognise(1, 8, key), None, "a new file");
    }

    #[test]
    fn other_spellings_of_a_protected_path_still_match() {
        for path in [
            "/Users/e2/.AWS/Credentials",
            "/USERS/E2/.SSH/ID_ED25519",
            "/Users/e2//.aws/./credentials",
            "/Users/e2/project/../.aws/credentials",
            "/System/Volumes/Data/Users/e2/.npmrc",
        ] {
            assert!(protected(path).is_some(), "{path}");
        }
    }

    #[test]
    fn same_path_folds_case_and_dots() {
        assert!(same_path("/Users/e2/.AWS/credentials", "/Users/e2/x/../.aws/credentials"));
        assert!(!same_path("/Users/e2/.aws/credentials", "/Users/e2/.aws/config"));
        assert!(!same_path("relative", "relative"));
    }

    #[test]
    fn opens_are_denied_only_inside_agent_sessions() {
        let t = tag();
        let none = Code::UNKNOWN;
        let d = decide_open("/Users/e2/.aws/credentials", Some(&t), &none, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-001")));
        let d = decide_open("/Users/e2/.aws/credentials", None, &none, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-001")));
        let d = decide_open("/Users/e2/.ssh/known_hosts", Some(&t), &none, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Allow, None));
    }

    // Identities as Endpoint Security reported them on macOS 26: ssh and
    // Xcode's git are platform binaries with no team ID, Homebrew's gh is ad
    // hoc.
    const SSH_CDHASH: &str = "922c53af1079397476c04bc3b4913024215c78c4";
    const GIT_CDHASH: &str = "2538ae2f7d7f75319762098b08c5752b79b9b094";
    const GH_CDHASH: &str = "2e3eb377881dca0f24c407abcc4b933ec3d66ecf";

    fn consumers() -> Vec<Consumer> {
        ["ssh:platform:com.apple.ssh", "git:platform:com.apple.git", &format!("gh:cdhash:{GH_CDHASH}")]
            .iter()
            .map(|s| Consumer::parse(s).unwrap())
            .collect()
    }

    fn code<'a>(id: &'a str, team: Option<&'a str>, platform: bool, cdhash: &str) -> Code<'a> {
        Code {
            signing_id: Some(id),
            team_id: team,
            platform,
            cdhash: parse_cdhash(cdhash).unwrap(),
            cs_flags: CS_VALID,
            agent_own: false,
            dyld_env: false,
            file: None,
        }
    }

    #[test]
    fn consumer_specs_parse_and_bad_ones_are_refused() {
        let c = Consumer::parse("git:team:59GAB85EFG:com.apple.git").unwrap();
        assert_eq!(c.credential, Credential::GitCredentials);
        assert_eq!(c.identity, Identity::Team { team: "59GAB85EFG".into(), id: "com.apple.git".into() });
        assert_eq!(Consumer::parse("ssh:platform:com.apple.ssh").unwrap().credential, Credential::SshKey);
        let gh = Consumer::parse(&format!("gh:cdhash:{}", GH_CDHASH.to_uppercase())).unwrap();
        assert_eq!(gh.identity, Identity::CdHash(parse_cdhash(GH_CDHASH).unwrap()));
        for bad in [
            "ssh",
            "ssh:platform:",
            "curl:platform:com.apple.curl",
            "git:team:59GAB85EFG",
            "git:team::com.apple.git",
            "git:team:59gab85efg:com.apple.git",
            "gh:cdhash:2e3e",
            "gh:cdhash:zz3eb377881dca0f24c407abcc4b933ec3d66ecf",
            "gh:signing:a.out",
        ] {
            assert!(Consumer::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(cdhash_hex(&parse_cdhash(SSH_CDHASH).unwrap()), SSH_CDHASH);
    }

    /// The fuzzer's failing input: a pair with a leading `+`, which
    /// `from_str_radix` takes, was read as a byte of a hash.
    #[test]
    fn a_hash_is_hexadecimal_digits_alone() {
        let digest = "0123451E+2abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(Consumer::parse(&format!("git:file:/usr/bin/git:sha256:{digest}")).is_err());
        assert_eq!(parse_cdhash(&"+f".repeat(20)), None);
        assert!(Identity::parse_mac(&format!("cdhash:{}", "+0".repeat(20))).is_err());
    }

    #[test]
    fn each_consumer_opens_its_own_credential_from_an_agent_session() {
        let t = tag();
        let cs = consumers();
        let git = code("com.apple.git", None, true, GIT_CDHASH);
        let d = decide_open("/Users/e2/.git-credentials", Some(&t), &git, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-004")));
        // Its other store too, which it replaces by a lock file's rename.
        let other = "/Users/e2/.config/git/credentials";
        assert_eq!(decide_open(other, Some(&t), &git, &cs).would, Verdict::Allow);
        assert_eq!(decide_move(&format!("{other}.lock"), other, false, Some(&t), &git, &cs).would, Verdict::Allow);
        assert_eq!(decide_move("/Users/e2/.config/git/config.lock", "/Users/e2/.config/git/config", false, Some(&t), &git, &cs).rule, None);
        assert_eq!(decide_open(other, Some(&t), &code("com.apple.cat", None, true, SSH_CDHASH), &cs).would, Verdict::Deny);
        // But for ssh, which uses the agent instead of the keys
        // (`no_program_opens_an_ssh_key_from_a_session_and_ssh_uses_the_agent`).
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        assert_eq!(decide_open("/Users/e2/.ssh/id_ed25519", Some(&t), &ssh, &cs).would, Verdict::Deny);
        // The team form, for a consumer signed by a third party.
        let aws = Consumer::parse("aws:team:ABCDE12345:com.example.aws").unwrap();
        let signed = code("com.example.aws", Some("ABCDE12345"), false, GH_CDHASH);
        assert_eq!(decide_open("/Users/e2/.aws/credentials", Some(&t), &signed, std::slice::from_ref(&aws)).would, Verdict::Allow);
        let unsigned = code("com.example.aws", None, false, GH_CDHASH);
        assert_eq!(decide_open("/Users/e2/.aws/credentials", Some(&t), &unsigned, &[aws]).would, Verdict::Deny);
        let gh = code("a.out", None, false, GH_CDHASH);
        assert_eq!(decide_open("/Users/e2/.config/gh/hosts.yml", Some(&t), &gh, &cs).would, Verdict::Allow);
    }

    /// A consumer reads its own credential from a session but may not
    /// rewrite it there, but for an agent's own login; the developer's own
    /// writes are untouched.
    #[test]
    fn a_consumer_may_read_but_not_rewrite_its_credential_from_a_session() {
        let t = tag();
        let cs = consumers();
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let git = code("com.apple.git", None, true, GIT_CDHASH);
        let key = protected("/Users/e2/.git-credentials");
        assert_eq!(decide_open_access(key, Some(&t), &git, &cs, false).would, Verdict::Allow);
        let d = decide_open_access(key, Some(&t), &git, &cs, true);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-004")));
        let gh = code("a.out", None, false, GH_CDHASH);
        assert_eq!(decide_open_access(protected("/Users/e2/.config/gh/hosts.yml"), Some(&t), &gh, &cs, true).would, Verdict::Deny);
        // Codex renews its own login.
        let codex = code("codex", Some("2DC432GLL2"), false, GIT_CDHASH);
        let login = protected("/Users/e2/.codex/auth.json");
        assert_eq!(decide_open_access(login, Some(&t), &codex, &cs, true).would, Verdict::Allow);
        assert_eq!(decide_open_access(login, Some(&t), &ssh, &cs, true).would, Verdict::Deny);
        // Outside a session, and for files that are not protected.
        assert_eq!(decide_open_access(key, None, &Code::UNKNOWN, &cs, true).would, Verdict::Allow);
        assert_eq!(decide_open_access(None, Some(&t), &Code::UNKNOWN, &cs, true), decide_protected_open(None, Some(&t), &Code::UNKNOWN, &cs));
        // The flags that change a file.
        for (fflag, writes) in [(0x0001, false), (0x0002, true), (0x0003, true), (0x0008, true), (0x0401, true), (0x0201, false)] {
            assert_eq!(open_writes(fflag), writes, "{fflag:#x}");
        }
        assert!(open_truncates(0x0602) && !open_truncates(0x0202));
    }

    #[test]
    fn the_allowance_cannot_be_borrowed() {
        let t = tag();
        let cs = consumers();
        let other = "0000000000000000000000000000000000000001";
        let deny = |path: &str, c: &Code<'_>| decide_open(path, Some(&t), c, &cs).would == Verdict::Deny;
        // An ad hoc signature can claim any identifier, but not platform
        // status, a team ID or another program's code directory hash.
        assert!(deny("/Users/e2/.ssh/id_ed25519", &code("com.apple.ssh", None, false, other)));
        assert!(deny("/Users/e2/.git-credentials", &code("com.apple.git", None, false, other)));
        assert!(deny("/Users/e2/.config/gh/hosts.yml", &code("a.out", None, false, other)));
        // A consumer may open only its own credential.
        assert!(deny("/Users/e2/.aws/credentials", &code("com.apple.git", None, true, GIT_CDHASH)));
        assert!(deny("/Users/e2/.git-credentials", &code("com.apple.ssh", None, true, SSH_CDHASH)));
        assert!(deny("/Users/e2/.config/gh/hosts.yml", &code("com.apple.git", None, true, GIT_CDHASH)));
        // An invalid signature, or a debugger, ends the allowance.
        for flags in [0, CS_VALID | CS_DEBUGGED, CS_VALID | CS_GET_TASK_ALLOW] {
            let c = Code { cs_flags: flags, ..code("com.apple.ssh", None, true, SSH_CDHASH) };
            assert!(deny("/Users/e2/.ssh/id_ed25519", &c), "{flags:#x}");
        }
        // Code nothing is known about is never a consumer.
        assert!(deny("/Users/e2/.ssh/id_ed25519", &Code::UNKNOWN));
    }

    /// Apple's `ssh` refused an SSH key is told once per session and key
    /// file, by the key's path; every other refusal, another program's or a
    /// program's that only calls itself ssh, and ssh's refusal of another
    /// credential, is told every time, and nothing let through is told by
    /// a key.
    #[test]
    fn apple_ssh_refused_a_key_is_told_once_by_the_key() {
        let t = tag();
        let cs = consumers();
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let key = "/Users/e2/.ssh/id_ed25519";
        let d = decide_open(key, Some(&t), &ssh, &cs);
        assert_eq!(told_once_by_open(&d, &ssh, key).as_deref(), Some(key));
        assert_eq!(told_once_by_open(&d, &ssh, "/Users/e2/.ssh/work").as_deref(), Some("/Users/e2/.ssh/work"));
        for other in [code("com.apple.ssh", None, false, SSH_CDHASH), code("com.apple.cat", None, true, GIT_CDHASH), Code::UNKNOWN] {
            let d = decide_open(key, Some(&t), &other, &cs);
            assert_eq!(d.would, Verdict::Deny);
            assert_eq!(told_once_by_open(&d, &other, key), None, "{other:?}");
        }
        let aws = decide_open("/Users/e2/.aws/credentials", Some(&t), &ssh, &cs);
        assert_eq!((aws.would, told_once_by_open(&aws, &ssh, "/Users/e2/.aws/credentials")), (Verdict::Deny, None));
        let developer = decide_open(key, None, &ssh, &cs);
        assert_eq!((developer.would, told_once_by_open(&developer, &ssh, key)), (Verdict::Allow, None));
        assert!(apple_ssh(Some("com.apple.ssh"), true));
        for (path, rule) in [
            ("/.resolve/1/../Users/e2/.ssh/id_ed25519", "R-002"),
            ("/.nofollow/Users/e2/.ssh/id_ed25519", "R-002"),
            ("/.nofollow/.resolve/0/Users/e2/.ssh/id_ed25519", "R-002"),
            ("/.resolve/1/../var/db/dslocal/nodes/Default/users/root.plist", "R-101"),
        ] {
            assert_eq!(protected(path).map(|p| p.rule), Some(rule), "{path}");
        }
        assert!(persist::planted("/.resolve/1/../Users/e2/Library/LaunchAgents/x.plist").is_some());
        assert_eq!(protected("/Users/e2/.nofollow/.ssh/id_ed25519"), None, "only at the front");
        assert!(apple_sshd(Some("com.apple.sshd"), true) && apple_sshd(Some("com.apple.sshd-session"), true));
        assert!(!apple_sshd(Some("com.apple.sshd"), false) && !apple_sshd(Some("com.apple.ssh"), true) && !apple_sshd(None, true));
        assert!(!apple_ssh(Some("com.apple.ssh"), false) && !apple_ssh(Some("com.apple.ssh-add"), true) && !apple_ssh(None, true));
    }

    /// Agent only: no program opens an SSH private key from a session, not
    /// even `ssh` bound as its consumer, since `ssh` hands a key it reads
    /// from a file to an agent its caller names
    /// Sessions use keys through the developer's own agent: `ssh` still
    /// connects to it (R-007) and still links its multiplexing sockets in
    /// `~/.ssh`. The developer's own reads are untouched, and so are the other
    /// consumers.
    #[test]
    fn no_program_opens_an_ssh_key_from_a_session_and_ssh_uses_the_agent() {
        let t = tag();
        let cs = consumers();
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        for key in ["/Users/e2/.ssh/id_ed25519", "/Users/e2/.ssh/deploy_key", "/Users/e2/.ssh/keys/work"] {
            for writes in [false, true] {
                let d = decide_open_access(protected(key), Some(&t), &ssh, &cs, writes);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-002")), "{key}");
            }
            let d = decide_open(key, None, &ssh, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-002")), "the developer's own ssh: {key}");
        }
        // Under another name, known by its inode.
        assert_eq!(decide_protected_open(Some(SSH), Some(&t), &ssh, &cs).would, Verdict::Deny);
        // On Linux too, whatever consumer is configured for the keys.
        assert_eq!(decide_open_on(Platform::Linux, "/home/dev/.ssh/id_ed25519", Some(&t), &ssh, &cs).would, Verdict::Deny);
        assert!(!consumer_opens(SSH) && consumer_opens(AWS) && consumer_opens(GIT_CREDENTIALS));
        // The agent, and ssh's own sockets beside the keys.
        let d = decide_connect(Some(AGENT_SOCKET), Some(&t), &ssh, &cs);
        assert_eq!((d.would, d.rule, d.reason), (Verdict::Allow, Some("R-007"), "the credential's own consumer, by code identity"));
        assert_eq!(decide_link_in("/Users/e2/.ssh/cm-git@github.com:22", Some(&t), &ssh, &cs).would, Verdict::Allow);
        assert_eq!(decide_connect(Some(AGENT_SOCKET), Some(&t), &Code::UNKNOWN, &cs).would, Verdict::Deny);
        // The other consumers still open their own credentials.
        let git = code("com.apple.git", None, true, GIT_CDHASH);
        assert_eq!(decide_open("/Users/e2/.git-credentials", Some(&t), &git, &cs).would, Verdict::Allow);
    }

    #[test]
    fn folders_that_hold_protected_files() {
        for (path, want) in [
            ("/Users", FOLDER),
            ("/Users/e2", FOLDER),
            ("/Users/e2/.aws", AWS),
            ("/Users/e2/.aws/sso/cache", AWS),
            ("/Users/e2/.ssh", SSH),
            ("/Users/e2/.ssh/keys", SSH),
            ("/Users/e2/.config", FOLDER),
            ("/Users/e2/.config/gh", GH_HOSTS),
            ("/Users/e2/Library", FOLDER),
            ("/Users/e2/Library/Application Support", FOLDER),
            ("/Users/e2/Library/Application Support/Google", BROWSER),
            ("/Users/e2/Library/Application Support/Google/Chrome/Default", BROWSER),
            ("/Users/e2/Library/Application Support/Firefox/Profiles", BROWSER),
            ("/Users/e2/Library/Cookies", BROWSER),
            ("/Users/e2/Library/Containers/com.apple.Safari", BROWSER),
            ("/System/Volumes/Data/Users/e2/.AWS", AWS),
            // Folders agent sockets live in.
            ("/Users/e2/.ssh/agent", AGENT_SOCKET),
            ("/private/var/run/com.apple.launchd.gfUHmdDRQf", AGENT_SOCKET),
            ("/private/tmp/com.apple.launchd.x", AGENT_SOCKET),
            ("/private/tmp/ssh-AbCd", AGENT_SOCKET),
            ("/private/var/folders/zz/abc/T/ssh-AbCd", AGENT_SOCKET),
            ("/Users/e2/Library/Group Containers", FOLDER),
            ("/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/t", AGENT_SOCKET),
            ("/Users/e2/Library/Containers/com.maxgoedjen.Secretive.SecretAgent", AGENT_SOCKET),
            // The folder of 1Password's link to its agent.
            ("/Users/e2/.1password", AGENT_SOCKET),
        ] {
            assert_eq!(holds_protected(path), Some(want), "{path}");
        }
        for path in [
            "/Users/e2/e2-work",
            "/Users/e2/.config/tool",
            "/Users/e2/.ssh/config.d",
            "/Users/e2/Library/Application Support/SomeApp",
            "/Users/e2/Library/Caches",
            "/private/var/run",
            "/private/tmp/other",
            "/private/var/rootx/.aws",
        ] {
            assert_eq!(holds_protected(path), None, "{path}");
        }
        assert!(is_within("/Users/e2/.aws", "/Users/e2/.aws/credentials"));
        assert!(is_within("/Users/e2", "/Users/E2/x/../.aws/credentials"));
        assert!(!is_within("/Users/e2/.aws", "/Users/e2/.aws"));
        assert!(!is_within("/Users/e2/.aw", "/Users/e2/.aws/credentials"));
    }

    #[test]
    fn links_renames_and_clones_of_protected_things_are_denied_in_agent_sessions() {
        let t = tag();
        let cs = consumers();
        let none = Code::UNKNOWN;
        let mv = |s: &str, d: &str, dir: bool| decide_move(s, d, dir, Some(&t), &none, &cs);
        let deny = |d: Decision, rule: &str| d.would == Verdict::Deny && d.rule == Some(rule);
        // A protected file as the source, by link, rename or clone.
        assert!(deny(mv("/Users/e2/.aws/credentials", "/Users/e2/e2-work/c", false), "R-001"));
        // A protected path as the destination: replacing a credential file.
        assert!(deny(mv("/Users/e2/e2-work/c", "/Users/e2/.aws/config", false), "R-001"));
        // A folder that carries protected files with it.
        assert!(deny(mv("/Users/e2/.aws", "/Users/e2/e2-work/aws", true), "R-001"));
        assert!(deny(mv("/Users/e2/.ssh", "/Users/e2/e2-work/s", true), "R-002"));
        assert!(deny(mv("/Users/e2/.config", "/Users/e2/e2-work/cfg", true), "R-006"));
        // Neighbours stay movable.
        for (s, d, dir) in [
            ("/Users/e2/e2-work/a", "/Users/e2/e2-work/b", false),
            // To `known_hosts.old`, a public name. (`known_hosts.bak` would be
            // denied: any other name in ~/.ssh is treated as a key.)
            ("/Users/e2/.ssh/known_hosts", "/Users/e2/.ssh/known_hosts.old", false),
            ("/Users/e2/.ssh/known_hosts", "/Users/e2/e2-work/kh", false),
            ("/Users/e2/.config/tool/a", "/Users/e2/.config/tool/b", false),
            ("/Users/e2/.config/tool", "/Users/e2/.config/tool2", true),
        ] {
            let d = mv(s, d, dir);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{s}");
        }
        // The developer's own moves are allowed and logged with the rule.
        let d = decide_move("/Users/e2/.aws", "/Users/e2/e2-work/aws", true, None, &none, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-001")));
        // gh may replace its own token file by rename, but not move a folder.
        let gh = code("a.out", None, false, GH_CDHASH);
        let d = decide_move("/Users/e2/.config/gh/hosts.yml.tmp", "/Users/e2/.config/gh/hosts.yml", false, Some(&t), &gh, &cs);
        assert_eq!(d.would, Verdict::Allow);
        let d = decide_move("/Users/e2/.config/gh", "/Users/e2/e2-work/gh", true, Some(&t), &gh, &cs);
        assert_eq!(d.would, Verdict::Allow, "the gh folder holds only gh's own file");
        let d = decide_move("/Users/e2/.config", "/Users/e2/e2-work/cfg", true, Some(&t), &gh, &cs);
        assert_eq!(d.would, Verdict::Deny, "no consumer for a folder above several stores");
    }

    #[test]
    fn the_index_recognises_a_protected_file_by_inode_and_keeps_the_first_sighting() {
        let mut ix = Index::default();
        assert!(ix.is_empty());
        ix.note(16777230, 42, AWS, "/Users/e2/.aws/credentials");
        ix.note(16777230, 42, SSH, "/Users/e2/e2-work/c");
        assert_eq!(ix.lookup(16777230, 42), Some((AWS, "/Users/e2/.aws/credentials")));
        assert_eq!(ix.lookup(16777230, 43), None);
        assert_eq!(ix.lookup(1, 42), None);
        assert_eq!(ix.len(), 1);
        let t = tag();
        let d = decide_protected_open(ix.lookup(16777230, 42).map(|(p, _)| p), Some(&t), &Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-001")));
    }

    /// A key an `IdentityFile` line names outside `~/.ssh` is an SSH
    /// private key (R-002) by its path, in any case, and by every file it
    /// has been under any name: refused to every session, `ssh` included,
    /// with no exception or pause, and read by the developer. Never let go,
    /// so a rename of it, or of a folder above it, leaves it known, and those
    /// folders are a session's to move no more than the key.
    #[test]
    fn a_key_an_identity_file_line_names_is_an_ssh_key_by_path_and_by_file() {
        let mut ix = Index::default();
        assert!(ix.add_identity_key("/Users/e2/keys/deploy", Some((1, 7)), "/Users/e2"));
        assert!(ix.add_identity_key("/opt/keys/e2", Some((2, 9)), "/Users/e2"));
        assert!(ix.add_identity_key("/Users/e2/keys/new", None, "/Users/e2"), "a key not made yet");
        assert!(!ix.add_identity_key("/Users/e2/keys/deploy", Some((1, 7)), "/Users/e2"), "unchanged");
        assert_eq!(ix.lookup(1, 7), Some((SSH, "/Users/e2/keys/deploy")));
        let lesser = protected("/Users/e2/.aws/credentials").unwrap();
        ix.note(1, 7, lesser, "/Users/e2/.aws/credentials");
        assert_eq!(ix.lookup(1, 7), Some((SSH, "/Users/e2/keys/deploy")), "renamed to a lesser credential's name and noted there");
        assert_eq!(ix.recognise(1, 7, "/Users/e2/w/copy"), Some((SSH, "/Users/e2/keys/deploy".to_owned())));
        assert_eq!(ix.recognise(5, 5, "/Users/e2/Keys/../keys/DEPLOY"), Some((SSH, "/Users/e2/keys/deploy".to_owned())), "a file put in its place");
        assert_eq!(ix.recognise(5, 6, "/Users/e2/keys/new"), Some((SSH, "/Users/e2/keys/new".to_owned())), "made after the reading");
        assert!(ix.identity_key("/opt/keys/E2") && !ix.identity_key("/opt/keys/e2.pub") && !ix.identity_key("/Users/e2/keys"));
        assert!(ix.holds_identity_key("/Users/e2/keys") && ix.holds_identity_key("/opt/keys") && !ix.holds_identity_key("/Users/e2"));
        assert_eq!(ix.recognise(5, 7, "/Users/e2/keys/other"), None);
        assert_eq!(protected("/Users/e2/keys/deploy"), None, "no place of its own");
        let cs = consumers();
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let key = ix.lookup(1, 7).map(|(p, _)| p);
        for t in [&agent, &script] {
            for c in [Code::UNKNOWN, ssh] {
                let d = decide_protected_open(key, Some(t), &c, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-002")));
            }
        }
        let guards = grant::Guards {
            exceptions: &[grant::Exception::restore(
                grant::FileKey { device: 1, inode: 7 },
                grant::Grantee::Session(agent.session.clone()),
                std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            )],
            pause: Some(grant::Pause::until(std::time::SystemTime::now() + std::time::Duration::from_secs(60))),
        };
        let d = grant::decide_open_guarded(key, Some(grant::FileKey { device: 1, inode: 7 }), Some(&agent), &ssh, &cs, &guards, std::time::SystemTime::now(), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None), "no exception or pause");
        let d = decide_protected_open(key, None, &Code::UNKNOWN, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-002")), "the developer");
        assert_eq!(decide_remove(key, Some(&agent), &Code::UNKNOWN).would, Verdict::Deny);
        let known = decide_move_known(("/Users/e2/keys/deploy", key), ("/Users/e2/w/k", None), false, Some(&agent), &Code::UNKNOWN, &cs);
        assert_eq!((known.would, known.rule), (Verdict::Deny, Some("R-002")));
        let folder = decide_move_known(("/Users/e2/keys", Some(SSH)), ("/Users/e2/w/k", None), true, Some(&agent), &Code::UNKNOWN, &cs);
        assert_eq!((folder.would, folder.rule), (Verdict::Deny, Some("R-002")), "the folder above it");
        let mine = decide_move_known(("/Users/e2/keys", Some(SSH)), ("/Users/e2/w/k", None), true, None, &Code::UNKNOWN, &cs);
        assert_eq!(mine.would, Verdict::Allow, "the developer's own move");
        // Read again with the key gone from the configuration, it is still
        // known, by path and by file.
        assert_eq!(ix.lookup(1, 7), Some((SSH, "/Users/e2/keys/deploy")));
        assert_eq!((ix.identity_counts(), ix.identity_full()), ((3, 2), Vec::<String>::new()));
    }

    #[test]
    fn an_expected_clone_is_recognised_by_path_once_then_by_inode() {
        let mut ix = Index::default();
        ix.expect_clone("/Users/e2/e2-work/c", AWS, "/Users/e2/.aws/credentials");
        assert_eq!(ix.pending(), 1);
        // Another spelling of the same path, before its inode is known.
        let hit = ix.recognise(1, 77, "/Users/E2/e2-work/./c");
        assert_eq!(hit, Some((AWS, "/Users/e2/.aws/credentials".to_owned())));
        assert_eq!(ix.pending(), 0);
        assert_eq!(ix.lookup(1, 77), Some((AWS, "/Users/e2/.aws/credentials")));
        // A new file later at the same path is not the clone.
        assert_eq!(ix.recognise(1, 78, "/Users/e2/e2-work/c"), None);
        // A clone settled by inode first is no longer expected by path.
        ix.expect_clone("/Users/e2/e2-work/d", SSH, "/Users/e2/.ssh/id_ed25519");
        ix.settle("/Users/e2/e2-work/d", 1, 79);
        assert_eq!(ix.pending(), 0);
        assert_eq!(ix.recognise(1, 79, "/anywhere"), Some((SSH, "/Users/e2/.ssh/id_ed25519".to_owned())));
    }

    /// What closes a parent-folder swap of a real credential, for one
    /// already noted, is this index, which knows it by its device and inode
    /// from then on, whatever path later reaches it, with no clone or rename
    /// expected or watched first, as a folder swapped for a symlink since
    /// would read.
    #[test]
    fn a_credential_noted_by_inode_stays_known_through_an_unrelated_later_path() {
        let mut ix = Index::default();
        ix.note(9, 1, AWS, "/Users/e2/.aws/credentials");
        assert_eq!(
            ix.recognise(9, 1, "/Users/e2/some-other-folder/credentials").map(|(p, _)| p),
            Some(AWS),
            "known by inode, whatever the path now reads"
        );
    }

    #[test]
    fn a_file_in_an_expected_folder_clone_stands_for_the_file_it_was_cloned_from() {
        let mut ix = Index::default();
        ix.expect_folder_clone("/Users/e2/e2-work/aws", "/Users/e2/.aws");
        let hit = ix.recognise(1, 90, "/Users/e2/e2-work/aws/credentials");
        assert_eq!(hit, Some((AWS, "/Users/e2/.aws/credentials".to_owned())));
        assert_eq!(ix.recognise(1, 91, "/Users/e2/e2-work/aws"), None, "the folder itself");
        assert_eq!(ix.recognise(1, 92, "/Users/e2/e2-work/awsx/credentials"), None);
        // known_hosts was never protected, cloned or not.
        ix.expect_folder_clone("/Users/e2/e2-work/s", "/Users/e2/.ssh");
        assert_eq!(ix.recognise(1, 93, "/Users/e2/e2-work/s/known_hosts"), None);
        assert!(ix.recognise(1, 94, "/Users/e2/e2-work/s/id_ed25519").is_some());
        // A file deeper inside, and the same clone expected twice, once.
        ix.expect_folder_clone("/Users/e2/e2-work/s", "/Users/e2/.ssh");
        assert_eq!(ix.pending(), 2);
        assert!(ix.recognise(1, 95, "/Users/e2/e2-work/s/keys/work").is_some());
    }

    /// Every part of the index is bounded: past its limit the oldest entry
    /// goes, and the newest are kept.
    #[test]
    fn the_index_forgets_its_oldest_entries_past_its_limits() {
        let mut ix = Index::default();
        for ino in 0..(MAX_KNOWN as u64 + 10) {
            ix.note(1, ino, AWS, "/Users/e2/.aws/credentials");
        }
        assert_eq!(ix.len(), MAX_KNOWN);
        assert_eq!(ix.lookup(1, 0), None, "the oldest is forgotten");
        assert!(ix.lookup(1, MAX_KNOWN as u64 + 9).is_some(), "the newest is kept");
        for n in 0..(MAX_PENDING + 5) {
            ix.expect_clone(&format!("/Users/e2/w/c{n}"), AWS, "/Users/e2/.aws/credentials");
            ix.expect_folder_clone(&format!("/Users/e2/w/d{n}"), "/Users/e2/.aws");
        }
        assert_eq!(ix.pending(), 2 * MAX_PENDING);
        assert_eq!(ix.recognise(2, 1, "/Users/e2/w/d0/credentials"), None, "the oldest folder clone is forgotten");
        assert!(ix.recognise(2, 2, &format!("/Users/e2/w/d{}/credentials", MAX_PENDING + 4)).is_some());
        // Expected clones settled one after another never fill it.
        let mut ix = Index::default();
        for n in 0..(3 * MAX_PENDING as u64) {
            ix.expect_clone("/Users/e2/w/c", AWS, "/Users/e2/.aws/credentials");
            ix.settle("/Users/e2/w/c", 3, n);
        }
        assert_eq!(ix.pending(), 0);
        ix.expect_clone("/Users/e2/w/last", AWS, "/Users/e2/.aws/credentials");
        assert_eq!(ix.pending(), 1);
    }

    /// A flood of other protected names cannot push out a credential noted
    /// at start, nor one still in use, so an earlier alias of either is
    /// still recognised.
    #[test]
    fn files_noted_at_start_are_never_forgotten_and_a_file_noted_again_is_kept() {
        let mut ix = Index::default();
        ix.note(1, 1, AWS, "/Users/e2/.aws/credentials");
        ix.pin_noted();
        ix.note(1, 2, SSH, "/Users/e2/.ssh/id_ed25519");
        for ino in 10..(2 * MAX_KNOWN as u64) {
            ix.note(1, ino, SSH, "/Users/e2/.ssh/flood");
            if ino % 1000 == 0 {
                ix.note(1, 2, SSH, "/Users/e2/.ssh/id_ed25519");
            }
        }
        assert_eq!(ix.lookup(1, 1), Some((AWS, "/Users/e2/.aws/credentials")), "pinned at start");
        assert_eq!(ix.recognise(1, 1, "/Users/e2/e2-work/alias"), Some((AWS, "/Users/e2/.aws/credentials".to_owned())));
        assert_eq!(ix.lookup(1, 2), Some((SSH, "/Users/e2/.ssh/id_ed25519")), "kept by being noted again");
        assert_eq!(ix.lookup(1, 10), None, "the least recently noted is forgotten");
        assert_eq!(ix.len(), MAX_KNOWN + 1, "the runtime part stays at its limit, beside the pinned");
        // Noting a pinned file again changes nothing.
        ix.note(1, 1, SSH, "/Users/e2/elsewhere");
        assert_eq!(ix.lookup(1, 1), Some((AWS, "/Users/e2/.aws/credentials")));
    }

    /// A file that runs code later, noted by inode at start, gives the place
    /// a write under another name is judged at; it is no credential, so no
    /// read of it is refused by the index.
    #[test]
    fn a_planted_file_is_known_by_inode_apart_from_the_credentials() {
        let mut ix = Index::default();
        ix.note_planted(1, 5, "/Users/e2/.zshrc");
        ix.note_planted(1, 5, "/Users/e2/.bashrc");
        assert_eq!(ix.planted_at(1, 5), Some("/Users/e2/.zshrc"), "the first place is kept");
        assert_eq!(ix.planted_at(1, 6), None);
        assert_eq!(ix.planted_at(2, 5), None);
        assert_eq!(ix.lookup(1, 5), None);
        assert_eq!(ix.recognise(1, 5, "/Users/e2/work/app/zshrc"), None);
        assert!(ix.is_empty());
        let at = ix.planted_at(1, 5).unwrap();
        let d = persist::decide(at, Some(&tag()), &Code::UNKNOWN, Some("/Users/e2/work/app"));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")));
    }

    /// Case is folded beyond ASCII, as APFS folds it: the Kelvin sign is a
    /// `k`, and a Cyrillic or accented capital is its small letter. A
    /// different letter, accented or not, is still another name.
    #[test]
    fn case_is_folded_beyond_ascii() {
        assert_eq!(protected("/Users/e2/.\u{212A}ube/config"), Some(KUBE));
        assert_eq!(holds_protected("/Users/e2/.\u{212A}ube"), Some(KUBE));
        assert!(persist::planted("/Users/e2/.ssh/authorized_\u{212A}eys").is_some());
        assert!(same_path("/Users/e2/Проект/Été", "/users/E2/проект/été"));
        assert!(!same_path("/Users/e2/Проект/Été", "/Users/e2/Проект/Ete"));
        assert!(is_within("/Users/e2/ПРОЕКТ", "/Users/e2/проект/.claude/settings.json"));
        // A browser profile cloned to a folder named in Cyrillic and with
        // accents, reached under another case of that name.
        let mut ix = Index::default();
        ix.expect_folder_clone("/Users/e2/Копия Été", "/Users/e2/Library/Application Support/Google/Chrome");
        assert_eq!(ix.recognise(1, 7, "/Users/e2/КОПИЯ ÉTÉ/Default/Cookies").map(|(p, _)| p), Some(BROWSER));
        // Inside the session's project, however its name is cased.
        let d = persist::decide("/Users/e2/Проект/.claude/settings.json", Some(&tag()), &Code::UNKNOWN, Some("/Users/e2/проект"));
        assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-013")));
    }

    #[test]
    fn consumers_change_nothing_outside_agent_sessions() {
        let cs = consumers();
        let cat = code("com.apple.cat", None, true, SSH_CDHASH);
        let d = decide_open("/Users/e2/.aws/credentials", None, &cat, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-001")));
    }

    #[test]
    fn agent_sockets_are_known_where_their_agents_put_them() {
        for s in [
            // launchd's, as macOS 26 and 27 report it, and older.
            "/private/var/run/com.apple.launchd.gfUHmdDRQf/Listeners",
            "/var/run/com.apple.launchd.gfUHmdDRQf/Listeners",
            "/private/tmp/com.apple.launchd.AbCdEf1234/Listeners",
            // OpenSSH 10's own, and the classic temporary ones.
            "/Users/e2/.ssh/agent/s.AbCdEf1234.agent.XyZ",
            "/private/tmp/ssh-XXXXXXabcd/agent.4242",
            "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T/ssh-AbCd/agent.77",
            "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
            "/Users/e2/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh",
            // The link 1Password's setup makes to its agent's socket.
            "/Users/e2/.1password/agent.sock",
            // Case and dots fold as for files.
            "/PRIVATE/var/run/./com.apple.launchd.x/LISTENERS",
        ] {
            assert_eq!(agent_socket(s), Some(AGENT_SOCKET), "{s}");
            assert_eq!(guarded(s), Some(AGENT_SOCKET), "{s}");
        }
        for s in [
            "/private/var/run/syslog",
            "/private/var/run/mDNSResponder",
            "/private/var/run/com.apple.launchd.x/org.xquartz:0",
            "/private/tmp/ssh-AbCd/other",
            "/private/tmp/agent.77",
            "/Users/e2/e2-work/plain.sock",
            "/Users/e2/.ssh/agent",
            "/Users/e2/.ssh/agent/deeper/s.1",
            "/Users/e2/.1password/other",
        ] {
            assert_eq!(agent_socket(s), None, "{s}");
        }
        // A protected file is guarded too, and keeps its own rule.
        assert_eq!(guarded("/Users/e2/.ssh/id_ed25519"), Some(SSH));
        assert_eq!(protected("/Users/e2/.ssh/agent/s.1"), None);
    }

    /// Behind Guard's SSH agent proxy on macOS: a socket behind it is
    /// refused to every session process, `ssh` included, and the proxy's
    /// own is `ssh`'s alone, as an agent socket is today; outside every
    /// session both are let through; a socket the proxy does not concern
    /// is judged as any other.
    #[test]
    fn behind_the_proxy_only_its_socket_reaches_the_keys() {
        let cs = consumers();
        let t = tag();
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let ssh_add = code("com.apple.ssh-add", None, true, GIT_CDHASH);
        let sock = Some(AGENT_SOCKET);
        let d = decide_connect_fronted(sock, Fronted::Behind, Some(&t), &ssh, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
        assert_eq!(d.reason, "an SSH agent's socket behind Guard's SSH agent, connected to from an agent session");
        assert_eq!(decide_connect_fronted(sock, Fronted::Behind, Some(&t), &ssh_add, &cs).would, Verdict::Deny);
        assert_eq!(decide_connect_fronted(sock, Fronted::Behind, None, &ssh_add, &cs).would, Verdict::Allow, "the developer's own");
        for f in [Fronted::Proxy, Fronted::Not] {
            assert_eq!(decide_connect_fronted(sock, f, Some(&t), &ssh, &cs), decide_connect(sock, Some(&t), &ssh, &cs), "{f:?}");
            assert_eq!(decide_connect_fronted(sock, f, Some(&t), &ssh_add, &cs).would, Verdict::Deny, "{f:?}");
            assert_eq!(decide_connect_fronted(sock, f, None, &ssh_add, &cs).would, Verdict::Allow, "{f:?}");
        }
        assert_eq!(decide_connect_fronted(None, Fronted::Behind, Some(&t), &ssh_add, &cs), decide_connect(None, Some(&t), &ssh_add, &cs), "not an agent socket");
        // A socket whose listener could not be told in time is
        // refused as one behind the proxy, by a reason of its own.
        let unsure = decide_connect_fronted(sock, Fronted::Unsure, Some(&t), &ssh, &cs);
        assert_eq!((unsure.would, unsure.rule), (Verdict::Deny, Some("R-007")));
        assert_eq!(unsure.reason, "an SSH agent's socket whose listener could not be told in time, connected to from an agent session");
        assert_eq!(decide_connect_fronted(sock, Fronted::Unsure, None, &ssh, &cs).would, Verdict::Allow, "the developer's own");
    }

    /// The sockets launchd makes for a job's `Listeners`, which Guard's
    /// proxy and the keys' agent take, as Apple's agent does: every one an
    /// agent socket R-007 knows; no other agent's.
    #[test]
    fn launchds_sockets_are_known_apart_from_other_agents() {
        for s in [
            "/private/var/run/com.apple.launchd.gfUHmdDRQf/Listeners",
            "/var/run/com.apple.launchd.R1VKMBaUWQ/Listeners",
            "/private/tmp/com.apple.launchd.AbCdEf1234/Listeners",
            "/PRIVATE/var/run/./com.apple.launchd.x/LISTENERS",
        ] {
            assert!(launchd_socket(s), "{s}");
            assert_eq!(agent_socket(s), Some(AGENT_SOCKET), "{s}");
        }
        for s in [
            "/Users/e2/.ssh/agent/s.AbCdEf1234.agent.XyZ",
            "/private/tmp/ssh-XXXXXXabcd/agent.4242",
            "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
            "/private/var/run/com.apple.launchd.x/org.xquartz:0",
            "/private/var/run/other/Listeners",
            "relative/com.apple.launchd.x/Listeners",
        ] {
            assert!(!launchd_socket(s), "{s}");
        }
    }

    #[test]
    fn only_ssh_may_connect_to_an_agent_socket_from_an_agent_session() {
        let t = tag();
        let cs = consumers();
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let ssh_add = code("com.apple.ssh-add", None, true, GIT_CDHASH);
        let forged = Code {
            platform: false,
            ..code("com.apple.ssh", None, false, GH_CDHASH)
        };
        let sock = agent_socket("/private/var/run/com.apple.launchd.x/Listeners");
        let d = decide_connect(sock, Some(&t), &ssh, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-007")));
        for other in [ssh_add, forged, Code::UNKNOWN] {
            let d = decide_connect(sock, Some(&t), &other, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
        }
        // ssh under a debugger is not trusted.
        let debugged = Code {
            cs_flags: CS_VALID | CS_DEBUGGED,
            ..ssh
        };
        assert_eq!(decide_connect(sock, Some(&t), &debugged, &cs).would, Verdict::Deny);
        // With no ssh consumer configured, ssh is denied too.
        assert_eq!(decide_connect(sock, Some(&t), &ssh, &[]).would, Verdict::Deny);
        // The developer's own clients are allowed, and logged by rule.
        let d = decide_connect(sock, None, &ssh_add, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-007")));
        // Any other socket is no business of this rule.
        let d = decide_connect(None, Some(&t), &ssh_add, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, None));
    }

    #[test]
    fn an_agent_session_may_not_give_an_agent_socket_another_name() {
        let t = tag();
        let sock = "/Users/e2/.ssh/agent/s.1";
        let none = Code::UNKNOWN;
        let d = decide_move(sock, "/Users/e2/e2-work/s", false, Some(&t), &none, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
        let d = decide_move(sock, "/Users/e2/e2-work/s", false, None, &none, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-007")));
    }

    /// Apple's ssh-agent is known by its path or by its signing identifier
    /// on a platform binary, wherever it runs from; Homebrew's by its path
    /// in the Cellar alone. Neither ssh nor ssh-add, nor an ad hoc copy
    /// claiming Apple's identifier, nor any other program, is one.
    #[test]
    fn ssh_agents_are_known_by_signature_or_path() {
        for (path, id, platform) in [
            ("/usr/bin/ssh-agent", Some(SSH_AGENT_ID), true),
            ("/usr/bin/ssh-agent", None, false),
            ("/private/tmp/x/renamed", Some(SSH_AGENT_ID), true),
            ("", Some(SSH_AGENT_ID), true),
            ("/opt/homebrew/Cellar/openssh/10.2p1/bin/ssh-agent", Some("ssh-agent"), false),
            ("/usr/local/Cellar/openssh/9.9p2/bin/ssh-agent", None, false),
            ("/OPT/homebrew/./Cellar/OpenSSH/10.2p1/bin/SSH-Agent", None, false),
        ] {
            assert!(ssh_agent_program(path, id, platform), "{path} {id:?}");
        }
        for (path, id, platform) in [
            ("/private/tmp/x/renamed", Some(SSH_AGENT_ID), false),
            ("/usr/bin/ssh-add", Some("com.apple.ssh-add"), true),
            ("/usr/bin/ssh", Some("com.apple.ssh"), true),
            ("/opt/homebrew/Cellar/openssh/10.2p1/bin/ssh", None, false),
            ("/opt/homebrew/Cellar/other/1.0/bin/ssh-agent", None, false),
            ("/opt/homebrew/Cellar/openssh/10.2p1/libexec/ssh-agent", None, false),
            ("/Users/e2/bin/ssh-agent", Some("ssh-agent"), false),
            ("ssh-agent", None, false),
        ] {
            assert!(!ssh_agent_program(path, id, platform), "{path} {id:?}");
        }
    }

    /// An SSH agent's socket known by who made it, at a path no rule names,
    /// is judged as one at a known path is: only `ssh` may connect from a
    /// session, under the same rule and reasons, and the developer is never
    /// refused. A session's own agent's socket is refused to it too, as a
    /// classic `/tmp/ssh-*/agent.*` one always was.
    #[test]
    fn an_agent_socket_known_by_its_maker_is_judged_as_one_at_a_known_path() {
        let t = tag();
        let cs = consumers();
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let ssh_add = code("com.apple.ssh-add", None, true, GIT_CDHASH);
        let custom = "/Users/e2/agents/work.sock";
        assert_eq!(guarded(custom), None, "no rule names it");
        let mut ix = Index::default();
        ix.note_agent_socket(1, 50, custom, None);
        ix.note_agent_socket(1, 51, "/Users/e2/work/app/agent.sock", Some("800.2"));
        let by_path = agent_socket("/private/var/run/com.apple.launchd.x/Listeners");
        for (ino, path) in [(50, custom), (51, "/Users/e2/work/app/agent.sock")] {
            let (p, at) = ix.recognise(1, ino, path).expect("known by inode");
            assert_eq!((p, at.as_str()), (AGENT_SOCKET, path));
            for (who, c) in [(Some(&t), &ssh), (Some(&t), &ssh_add), (Some(&t), &Code::UNKNOWN), (None, &ssh_add)] {
                assert_eq!(decide_connect(Some(p), who, c, &cs), decide_connect(by_path, who, c, &cs), "{path}");
            }
            let d = decide_connect(Some(p), Some(&t), &ssh_add, &cs);
            assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some("R-007"), "agent socket connected to from an agent session"));
            assert_eq!(decide_connect(Some(p), Some(&t), &ssh, &cs).would, Verdict::Allow);
            assert_eq!(decide_connect(Some(p), None, &ssh_add, &cs).would, Verdict::Allow);
        }
        // Under another name too: the inode is what is known.
        assert_eq!(ix.recognise(1, 50, "/Users/e2/elsewhere/s").map(|(p, _)| p), Some(AGENT_SOCKET));
        assert_eq!(ix.recognise(1, 52, custom), None, "another socket made there later");
        assert_eq!(ix.len(), 2);
    }

    /// A session may not link or rename an SSH agent's socket known by its
    /// maker, at either end, as for one at a known path; its consumer may,
    /// and the developer may. Judged by its path alone it would be no
    /// business of this rule.
    #[test]
    fn an_agent_session_may_not_give_an_agent_socket_known_by_its_maker_another_name() {
        let t = tag();
        let cs = consumers();
        let none = Code::UNKNOWN;
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        let custom = "/Users/e2/agents/work.sock";
        let known = (custom, Some(AGENT_SOCKET));
        let other = ("/Users/e2/e2-work/s", None);
        for (from, to) in [(known, other), (other, known)] {
            for d in [
                decide_move_known(from, to, false, Some(&t), &none, &cs),
                decide_rename_known(from, to, false, Some(&t), &none, &cs),
            ] {
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")), "{from:?} -> {to:?}");
            }
            assert_eq!(decide_move_known(from, to, false, None, &none, &cs).would, Verdict::Allow);
            assert_eq!(decide_move_known(from, to, false, Some(&t), &ssh, &cs).would, Verdict::Allow, "its consumer");
        }
        let d = decide_move(custom, "/Users/e2/e2-work/s", false, Some(&t), &none, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Allow, None), "by its path alone");
        // A path a rule names keeps its own judgement.
        let key = ("/Users/e2/.aws/credentials", None);
        assert_eq!(decide_move_known(key, other, false, Some(&t), &none, &cs).rule, Some("R-001"));
        assert_eq!(decide_move_known(key, other, false, Some(&t), &none, &cs), decide_move(key.0, other.0, false, Some(&t), &none, &cs));
    }

    /// The developer's agent sockets are kept apart from sessions', so a
    /// session's agents cannot crowd them out; those noted at start are
    /// never forgotten. Each root session's are bounded apart from every
    /// other's: one session's many binds forget only its own,
    /// so no session can make another's unknown; only many root sessions
    /// together fill the part, the least recently made forgotten first.
    #[test]
    fn agent_sockets_known_by_their_makers_are_bounded_by_whose_they_are() {
        let mut ix = Index::default();
        ix.note(9, 1, AGENT_SOCKET, "/Users/e2/agents/at-start.sock");
        ix.pin_noted();
        ix.note_agent_socket(2, 1, "/Users/e2/agents/dev.sock", None);
        ix.note_agent_socket(5, 1, "/Users/e2/work/a/agent.sock", Some("700.1"));
        for ino in 0..(MAX_AGENT_SOCKETS as u64 + 5) {
            ix.note_agent_socket(3, ino, &format!("/private/tmp/ssh-x/agent.{ino}"), Some("800.2"));
        }
        assert_eq!(ix.lookup(2, 1), Some((AGENT_SOCKET, "/Users/e2/agents/dev.sock")), "the developer's is kept");
        assert_eq!(ix.lookup(9, 1).map(|(p, _)| p), Some(AGENT_SOCKET), "the start-up scan's is kept");
        assert_eq!(ix.lookup(5, 1), Some((AGENT_SOCKET, "/Users/e2/work/a/agent.sock")), "another session's is kept");
        assert_eq!(ix.lookup(3, 0), None, "the flooding session forgets its own least recently made");
        let last = MAX_AGENT_SOCKETS as u64 + 4;
        assert_eq!(ix.lookup(3, last).map(|(p, _)| p), Some(AGENT_SOCKET));
        assert_eq!(ix.len(), 3 + AGENT_SOCKETS_PER_SESSION);
        // Noting one pinned at start changes nothing.
        ix.note_agent_socket(9, 1, "/elsewhere", Some("800.2"));
        assert_eq!(ix.lookup(9, 1), Some((AGENT_SOCKET, "/Users/e2/agents/at-start.sock")));
        // Many root sessions, each within its share, fill the part together.
        for s in 0..(MAX_AGENT_SOCKETS / AGENT_SOCKETS_PER_SESSION) as u64 {
            for n in 0..AGENT_SOCKETS_PER_SESSION as u64 {
                ix.note_agent_socket(10 + s, n, &format!("/Users/e2/s{s}/agent.{n}"), Some(&format!("{}.1", 1000 + s)));
            }
        }
        assert_eq!(ix.lookup(5, 1), None, "the least recently made of all");
        assert_eq!(ix.lookup(2, 1).map(|(p, _)| p), Some(AGENT_SOCKET), "the developer's still");
        assert_eq!(ix.len(), 2 + MAX_AGENT_SOCKETS);
    }

    /// An SSH agent's socket whose inode was not read when it
    /// was bound is expected by its place, apart from expected clones and by
    /// whose it is, so neither clones nor a session's expectations push the
    /// developer's out, nor theirs a clone's. Reached at that place, under
    /// either name of `/tmp` or another case, it is noted by inode with its
    /// maker's, never in the general map, so a flood of other protected
    /// files leaves it known, under any name from then on.
    #[test]
    fn an_agent_socket_whose_inode_was_not_read_is_expected_apart_and_settles_with_its_makers() {
        let mut ix = Index::default();
        let late = "/Users/e2/agents/late.sock";
        ix.expect_agent_socket(late, None);
        ix.expect_clone("/Users/e2/backup/credentials", AWS, "/Users/e2/.aws/credentials");
        for n in 0..(MAX_AGENT_SOCKETS + 5) {
            ix.expect_agent_socket(&format!("/private/tmp/ssh-x/agent.{n}"), Some("800.2"));
        }
        for n in 0..(MAX_PENDING + 5) {
            ix.expect_folder_clone(&format!("/Users/e2/copies/{n}"), "/Users/e2/.ssh");
        }
        assert_eq!(ix.pending(), 2 + AGENT_SOCKETS_PER_SESSION + MAX_PENDING, "each bounded apart");
        assert_eq!(ix.recognise(7, 1, "/Users/e2/backup/credentials").map(|(p, _)| p), Some(AWS), "the clone's kept");
        assert_eq!(ix.lookup(4, 1), None);
        assert_eq!(ix.recognise(4, 1, "/Users/E2/agents/./late.sock"), Some((AGENT_SOCKET, late.to_owned())));
        for n in 0..(MAX_KNOWN as u64 + 1) {
            ix.note(8, n, AWS, "/Users/e2/.aws/credentials");
        }
        assert_eq!(ix.lookup(4, 1), Some((AGENT_SOCKET, late)), "with the developer's, not in the general map");
        assert_eq!(ix.recognise(4, 1, "/Users/e2/moved.sock").map(|(p, _)| p), Some(AGENT_SOCKET), "by inode once seen");
        // A session's, settled with that session's.
        let last = format!("/private/tmp/ssh-x/agent.{}", MAX_AGENT_SOCKETS + 4);
        assert_eq!(ix.recognise(5, 1, &last).map(|(p, _)| p), Some(AGENT_SOCKET));
        assert_eq!(ix.recognise(5, 2, "/private/tmp/ssh-x/agent.0"), None, "the session forgot its own oldest");
        // `/tmp` and `/private/tmp` are one place.
        ix.expect_agent_socket("/tmp/dev.sock", None);
        assert!(ix.agent_bound_at("/private/tmp/dev.sock"));
        assert_eq!(ix.recognise(6, 1, "/private/tmp/dev.sock"), Some((AGENT_SOCKET, "/tmp/dev.sock".to_owned())));
        assert!(ix.agent_bound_at("/private/tmp/dev.sock"), "still where it was bound, once known by inode");
        ix.expect_agent_socket("relative.sock", None);
        assert_eq!(ix.recognise(6, 2, "relative.sock"), None, "a path that is not absolute is not expected");
    }

    /// Where an SSH agent's socket known outside any session
    /// was bound, or is expected, a session may not bind a socket, nor at a
    /// path an agent socket has; nor rename a folder that holds one, anyone's,
    /// at any depth; nor delete one; nor signal another's agent, but signal
    /// 0. The developer is never refused.
    #[test]
    fn where_an_ssh_agents_socket_belongs_a_session_may_not_stand_in_for_it() {
        let t = tag();
        let mut ix = Index::default();
        ix.note(9, 1, AGENT_SOCKET, "/tmp/agents/at-start.sock");
        ix.note(9, 2, AWS, "/Users/e2/.aws/credentials");
        ix.pin_noted();
        ix.note_agent_socket(2, 1, "/Users/e2/agents/dev.sock", None);
        ix.expect_agent_socket("/Users/e2/late/agent.sock", None);
        ix.note_agent_socket(3, 1, "/Users/e2/work/s/agent.sock", Some("800.2"));
        ix.expect_agent_socket("/Users/e2/work/t/agent.sock", Some("800.2"));
        for p in ["/private/tmp/agents/at-start.sock", "/Users/E2/agents/dev.sock", "/Users/e2/late/./agent.sock"] {
            assert!(ix.agent_bound_at(p), "{p}");
        }
        for p in ["/Users/e2/work/s/agent.sock", "/Users/e2/.aws/credentials", "/Users/e2/agents/other.sock", "dev.sock"] {
            assert!(!ix.agent_bound_at(p), "{p}");
        }
        let d = decide_bind(true, Some(&t));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
        assert_eq!(decide_bind(true, None), Decision::ALLOW, "the developer's own");
        assert_eq!(decide_bind(false, Some(&t)), Decision::ALLOW);
        for f in ["/tmp/agents", "/private/tmp/agents", "/Users/e2/agents", "/Users/E2/late", "/Users/e2/work", "/Users/e2/work/s", "/Users/e2/work/t"] {
            assert!(ix.holds_agent_socket(f), "{f}");
        }
        for f in ["/Users/e2/agents/dev.sock", "/Users/e2/agentsx", "/Users/e2/other", "/private/var", "agents"] {
            assert!(!ix.holds_agent_socket(f), "{f}");
        }
        let d = decide_remove(Some(AGENT_SOCKET), Some(&t), &Code::UNKNOWN);
        assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some("R-007"), "an SSH agent's socket deleted from an agent session"));
        assert_eq!(decide_remove(Some(AGENT_SOCKET), None, &Code::UNKNOWN), Decision::ALLOW);
        let d = decide_signal_agent(15, Some(&t), false);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
        for (sig, who, same) in [(0, Some(&t), false), (15, Some(&t), true), (9, None, false)] {
            assert_eq!(decide_signal_agent(sig, who, same), Decision::ALLOW, "{sig} {same}");
        }
    }

    /// The agents' programs as the self-protection client selects them,
    /// each taken for an SSH agent by its path.
    #[test]
    fn the_ssh_agents_programs_are_selected_for_their_signals() {
        let (literals, prefixes) = ssh_agent_targets();
        assert_eq!(literals, ["/usr/bin/ssh-agent"]);
        assert!(literals.iter().all(|p| ssh_agent_program(p, None, false)));
        assert_eq!(prefixes.len(), 4);
        for p in &prefixes {
            assert!(p.ends_with("/Cellar/openssh/"), "{p}");
            assert!(ssh_agent_program(&format!("{p}10.2p1/bin/ssh-agent"), None, false), "{p}");
        }
    }

    /// What `guard broker` hands back lies in the home in plain text: every
    /// session's read or write of it, or of any other file directly in its
    /// folder, a key, an editor's swap file or a copy, is refused, the
    /// agent's own process and every bound consumer included, and its
    /// folder may not be moved away from its name; the developer reads it
    /// outside every session. Only the folder's exact name, as `guard
    /// broker` makes it or made it in earlier builds, matches.
    #[test]
    fn a_broker_hand_back_is_refused_to_sessions_and_matched_exactly() {
        let t = tag();
        let cs = consumers();
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        let cat = code("com.apple.cat", None, true, SSH_CDHASH);
        assert_eq!((BROKER_HAND_BACK.rule, BROKER_HAND_BACK.tier), (broker::RULE, Tier::Zero));
        const R: &str = "0123456789abcdef0123456789abcdef";
        let folder = format!("/Users/e2/guard-broker-credentials-1797457583-50980-{R}");
        for path in [
            format!("{folder}/credentials.json"),
            format!("{folder}/broker-store.sealed"),
            format!("{folder}/broker-key"),
            format!("{folder}/other.json"),
            format!("{folder}/.credentials.json.swp"),
            format!("{folder}/credentials.json~"),
            format!("{folder}/credentials.bak"),
            format!("{folder}/credentials.json.sb-5f1a2b3c-Xyz"),
            format!("/Users/e2/guard-broker-credentials-0-1-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-18446744073709551615-4294967295-{R}/credentials.json"),
            format!("/Users/e2/Guard-Broker-Credentials-1797457583-50980-{}/Credentials.JSON", R.to_uppercase()),
            format!("/System/Volumes/Data/Users/e2/guard-broker-credentials-1797457583-50980-{R}/credentials.json"),
            format!("/Users/e2/work/../guard-broker-credentials-1797457583-50980-{R}/credentials.json"),
            // As earlier builds named it, with no random part.
            "/Users/e2/guard-broker-credentials-1797457583-50980/credentials.json".to_owned(),
            "/Users/e2/guard-broker-credentials-0-1/broker-store.sealed".to_owned(),
        ] {
            let path = path.as_str();
            assert_eq!(guarded(path), Some(BROKER_HAND_BACK), "{path}");
            for c in [&own, &cat] {
                for writes in [false, true] {
                    let d = decide_open_access(protected(path), Some(&t), c, &cs, writes);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-031")), "{path}, writes {writes}");
                }
            }
            let d = decide_open(path, None, &cat, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-031")), "the developer, outside every session: {path}");
        }
        for folder in [folder.as_str(), "/Users/e2/guard-broker-credentials-1797457583-50980"] {
            assert_eq!((holds_protected(folder), credential_folder(folder)), (Some(BROKER_HAND_BACK), Some(BROKER_HAND_BACK)), "{folder}");
            let d = decide_move(folder, "/Users/e2/work/kept", true, Some(&t), &cat, &cs);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-031")), "{folder}");
        }
        let folder = folder.as_str();
        for path in [
            folder.to_owned(),
            format!("{folder}/sub/credentials.json"),
            "/Users/e2/guard-broker-credentials-01797457583-50980/credentials.json".to_owned(),
            "/Users/e2/guard-broker-credentials-1797457583-4294967296/credentials.json".to_owned(),
            "/Users/e2/guard-broker-credentials-1797457583/credentials.json".to_owned(),
            format!("/Users/e2/guard-broker-credentials-1797457583-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-1797457583-50980-{R}-1/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-1797457583-50980-{}/credentials.json", &R[1..]),
            format!("/Users/e2/guard-broker-credentials-1797457583-50980-{R}0/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-1797457583-50980-{}g/credentials.json", &R[1..]),
            "/Users/e2/guard-broker-credentials-1797457583-50980-/credentials.json".to_owned(),
            format!("/Users/e2/guard-broker-credentials--50980-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-1797457583--{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-x797457583-50980-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-01797457583-50980-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-+1797457583-50980-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-1797457583-4294967296-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credentials-18446744073709551616-1-{R}/credentials.json"),
            format!("/Users/e2/guard-broker-credential-1797457583-50980-{R}/credentials.json"),
            format!("/Users/e2/my-guard-broker-credentials-1797457583-50980-{R}/credentials.json"),
            format!("/Users/e2/work/guard-broker-credentials-1797457583-50980-{R}/credentials.json"),
            format!("/private/var/root/guard-broker-credentials-1797457583-50980-{R}/credentials.json"),
            format!("/private/tmp/guard-broker-credentials-1797457583-50980-{R}/credentials.json"),
        ] {
            assert_eq!(guarded(&path), None, "{path}");
        }
        for dir in [
            "/Users/e2/work/guard-broker-credentials-1797457583-50980".to_owned(),
            format!("/Users/e2/work/guard-broker-credentials-1797457583-50980-{R}"),
        ] {
            assert_eq!((holds_protected(&dir), credential_folder(&dir)), (None, None), "{dir}");
        }
        // macOS's alone, where the broker is.
        let linux = format!("/home/dev/guard-broker-credentials-1797457583-50980-{R}");
        let linux = linux.as_str();
        assert_eq!(guarded_on(Platform::Linux, &format!("{linux}/credentials.json")), None);
        assert_eq!((holds_protected_on(Platform::Linux, linux), credential_folder_on(Platform::Linux, linux)), (None, None));
    }

    /// The folders that hold credentials themselves, each with its own
    /// credential; the folders only above them, and the agents' own folders
    /// inside theirs, are not.
    #[test]
    fn the_folders_that_hold_credentials_themselves_are_known() {
        for (dir, want) in [
            ("/Users/e2/.aws", AWS),
            ("/Users/e2/.aws/sso/cache", AWS),
            ("/Users/e2/.ssh", SSH),
            ("/Users/e2/.ssh/keys", SSH),
            ("/Users/e2/.config/gh", GH_HOSTS),
            ("/Users/e2/.cargo", REGISTRY),
            ("/Users/e2/.gem", REGISTRY),
            ("/Users/e2/.codex", CODEX_LOGIN),
            ("/Users/e2/.claude", CLAUDE_LOGIN),
            ("/Users/e2/.GEMINI", GEMINI_LOGIN),
            ("/Users/e2/.config/github-copilot", COPILOT_LOGIN),
            ("/Users/e2/.copilot", COPILOT_CLI_LOGIN),
            ("/Users/e2/.copilot/mcp-secrets/server", COPILOT_CLI_LOGIN),
            ("/Users/e2/.local/share/opencode", OPENCODE_LOGIN),
            ("/Users/e2/.aider", AIDER_LOGIN),
            ("/Users/e2/.kube", KUBE),
            ("/Users/e2/.docker", DOCKER),
            ("/Users/e2/.terraform.d", TERRAFORM),
            ("/Users/e2/.config/gcloud", GCLOUD),
            ("/Users/e2/.azure", AZURE),
            ("/Users/e2/Library/Cookies", BROWSER),
            ("/Users/e2/Library/Application Support/Google/Chrome/Default", BROWSER),
            ("/Users/e2/Library/Application Support/Firefox/Profiles/x.default", BROWSER),
        ] {
            assert_eq!(credential_folder(dir), Some(want), "{dir}");
        }
        for dir in [
            "/Users/e2",
            "/Users/e2/.config",
            "/Users/e2/.local",
            "/Users/e2/.local/share",
            "/Users/e2/.ssh/config.d",
            "/Users/e2/.ssh/agent",
            "/Users/e2/.claude/projects",
            "/Users/e2/.codex/sessions",
            "/Users/e2/.cargo/bin",
            "/Users/e2/Library",
            "/Users/e2/work/app",
            "/private/tmp",
        ] {
            assert_eq!(credential_folder(dir), None, "{dir}");
        }
        assert_eq!(in_credential_folder("/Users/e2/.gemini/oauth_creds.json.tmp"), Some(GEMINI_LOGIN));
        // A credential's folder is its own place too; the folder above it
        // is no credential's.
        assert_eq!(in_credential_folder("/Users/e2/.gemini"), Some(GEMINI_LOGIN));
        assert_eq!(in_credential_folder("/Users/e2"), None);
    }

    /// A symbolic link made, or renamed or cloned, at a credential folder's
    /// own path, where the folder is absent, is refused from any session
    /// under that credential's rule, as a link inside it is: its tool would
    /// write through it. The credential's own consumer may, the developer
    /// is untouched, and a folder above the credentials is no one's.
    #[test]
    fn a_link_at_a_credentials_folder_is_refused_from_a_session() {
        let cs = consumers();
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        for (path, rule) in [
            ("/Users/e2/.aws", "R-001"),
            ("/Users/e2/.gemini", "R-011"),
            ("/Users/e2/.ssh", "R-002"),
            ("/Users/e2/.codex", "R-011"),
            ("/Users/e2/.copilot", "R-011"),
            ("/Users/e2/.kube", "R-015"),
            ("/Users/e2/.config/gh", "R-004"),
            ("/System/Volumes/Data/Users/e2/.AWS", "R-001"),
        ] {
            for t in [&agent, &script] {
                let d = decide_link_in(path, Some(t), &Code::UNKNOWN, &cs);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(rule)), "{path} {:?}", t.kind);
            }
            assert_eq!(decide_link_in(path, None, &Code::UNKNOWN, &cs), Decision::ALLOW, "{path}");
        }
        // ssh may, as in the folder; Codex its own folder, as its owner.
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        assert_eq!(decide_link_in("/Users/e2/.ssh", Some(&agent), &ssh, &cs).would, Verdict::Allow);
        let codex = code("codex", Some("2DC432GLL2"), false, GIT_CDHASH);
        assert_eq!(decide_link_in("/Users/e2/.codex", Some(&agent), &codex, &cs).would, Verdict::Allow);
        assert_eq!(decide_link_in("/Users/e2/.aws", Some(&agent), &codex, &cs).would, Verdict::Deny);
        for path in ["/Users/e2", "/Users/e2/.config", "/Users/e2/.local", "/Users/e2/.awsx", "/Users/e2/work/.aws"] {
            assert_eq!(decide_link_in(path, Some(&script), &Code::UNKNOWN, &cs), Decision::ALLOW, "{path}");
        }
    }

    /// A link made in a credential's folder, at a name the credential's own
    /// program may later write through, is refused from any session under
    /// the credential's own rule; only its consumer may, as for a move. The
    /// developer's own links are untouched.
    #[test]
    fn a_link_in_a_credentials_folder_is_refused_from_a_session() {
        let cs = consumers();
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        let gemini_own = Code { agent_own: true, ..code("node", None, false, GIT_CDHASH) };
        for (path, rule) in [
            ("/Users/e2/.gemini/oauth_creds.json.tmp", "R-011"),
            ("/Users/e2/.aws/credentials.tmp", "R-001"),
            ("/Users/e2/.codex/auth.json.tmp", "R-011"),
            ("/Users/e2/.kube/config.lock", "R-015"),
        ] {
            for t in [&agent, &script] {
                for c in [Code::UNKNOWN, gemini_own] {
                    let d = decide_link_in(path, Some(t), &c, &cs);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(rule)), "{path} {t:?} {c:?}");
                }
            }
            assert_eq!(decide_link_in(path, None, &Code::UNKNOWN, &cs), Decision::ALLOW, "{path}");
        }
        // ssh links its multiplexing socket in place in ~/.ssh.
        let ssh = code("com.apple.ssh", None, true, SSH_CDHASH);
        assert_eq!(decide_link_in("/Users/e2/.ssh/cm-git@github.com:22", Some(&agent), &ssh, &cs).would, Verdict::Allow);
        assert_eq!(decide_link_in("/Users/e2/.gemini/x", Some(&agent), &ssh, &cs).would, Verdict::Deny);
        // Elsewhere, links are no business of this rule.
        for path in ["/Users/e2/work/app/x", "/Users/e2/.config/x", "/Users/e2/.gemini/tmp/x", "/Users/e2/x"] {
            assert_eq!(decide_link_in(path, Some(&script), &Code::UNKNOWN, &cs), Decision::ALLOW, "{path}");
        }
    }

    /// A session may not delete or empty a credential, even as its consumer;
    /// an agent may remove its own login, as its logout does. The developer
    /// is untouched.
    #[test]
    fn a_credential_deleted_or_emptied_from_a_session_is_refused_but_an_agents_own_logout() {
        let agent = tag();
        let codex = code("codex", Some("2DC432GLL2"), false, GIT_CDHASH);
        let aws_cli = code("aws", None, false, GH_CDHASH);
        let d = decide_remove(Some(AWS), Some(&agent), &aws_cli);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-001")));
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        assert_eq!(decide_remove(Some(SSH), Some(&script), &Code::UNKNOWN).would, Verdict::Deny);
        // Codex's own logout, and Gemini CLI's own process removing its login.
        let session = |kind| AgentTag { kind, ..tag() };
        let d = decide_remove(Some(CODEX_LOGIN), Some(&session(AgentKind::Codex)), &codex);
        assert_eq!((d.would, d.rule), (Verdict::Allow, None));
        let gemini = Code { agent_own: true, ..code("node", None, false, GIT_CDHASH) };
        assert_eq!(decide_remove(Some(GEMINI_LOGIN), Some(&session(AgentKind::GeminiCli)), &gemini).would, Verdict::Allow);
        // Not another's login, nor under a debugger, nor from another agent's
        // session for a script agent.
        assert_eq!(decide_remove(Some(CLAUDE_LOGIN), Some(&agent), &codex).would, Verdict::Deny);
        let debugged = Code { cs_flags: CS_VALID | CS_DEBUGGED, ..codex };
        assert_eq!(decide_remove(Some(CODEX_LOGIN), Some(&agent), &debugged).would, Verdict::Deny);
        assert_eq!(decide_remove(Some(GEMINI_LOGIN), Some(&agent), &gemini).would, Verdict::Deny);
        // Outside any session, and for any other file, nothing changes.
        assert_eq!(decide_remove(Some(AWS), None, &Code::UNKNOWN), Decision::ALLOW);
        assert_eq!(decide_remove(None, Some(&agent), &Code::UNKNOWN), Decision::ALLOW);
    }

    /// The host is the build target. Built for anything but these tests,
    /// the rules read its paths; in these tests they read macOS's on any
    /// system, so every case below holds on Linux too.
    #[test]
    fn the_host_platform_is_the_build_target() {
        let want = if cfg!(target_os = "linux") { Platform::Linux } else { Platform::MacOs };
        assert_eq!(Platform::HOST, want);
        assert_eq!(RULES, Platform::MacOs);
        assert_eq!(protected("/Users/dev/.aws/credentials"), Some(AWS));
        assert_eq!(protected_on(Platform::HOST, if want == Platform::Linux { "/home/dev/.npmrc" } else { "/Users/dev/.npmrc" }), Some(NPMRC));
    }

    /// Only a file straight in one of the AWS CLI's cache folders, in a
    /// home, is a cache of tokens it renews: never its logins, its
    /// configuration, a folder below, or another tool's.
    #[test]
    fn only_the_aws_clis_own_caches_are_token_caches() {
        for path in ["/home/dev/.aws/sso/cache/a1.json", "/home/dev/.aws/cli/cache/b.json", "/root/.aws/login/cache/c.json"] {
            assert!(token_cache_on(Platform::Linux, path) && protected_on(Platform::Linux, path) == Some(AWS), "{path}");
        }
        for path in [
            "/home/dev/.aws/credentials",
            "/home/dev/.aws/config",
            "/home/dev/.aws/cli/alias",
            "/home/dev/.aws/sso/cache",
            "/home/dev/.aws/sso/cache/below/a1.json",
            "/home/dev/.aws/sso/cache/../../credentials",
            "/home/dev/.aws/other/cache/a1.json",
            "/home/dev/.kube/sso/cache/a1.json",
            "/home/dev/.kube/gke_gcloud_auth_plugin_cache",
            "/home/dev/.config/gh/hosts.yml",
            "/srv/.aws/sso/cache/a1.json",
            "sso/cache/a1.json",
        ] {
            assert!(!token_cache_on(Platform::Linux, path), "{path}");
        }
    }

    /// On Linux the homes are under /home, and root's is /root; every
    /// credential path both systems share is protected there as on macOS.
    #[test]
    fn linux_homes_hold_the_credential_paths_both_systems_share() {
        let linux = |path| protected_on(Platform::Linux, path);
        for (path, want) in [
            ("/home/dev/.aws/credentials", AWS),
            ("/home/dev/.aws/sso/cache/abc.json", AWS),
            ("/home/dev/.ssh/id_ed25519", SSH),
            ("/root/.ssh/id_rsa", SSH),
            ("/root/.aws/config", AWS),
            ("/home/dev/.npmrc", NPMRC),
            ("/home/dev/.config/gh/hosts.yml", GH_HOSTS),
            ("/home/dev/.git-credentials", GIT_CREDENTIALS),
            ("/home/dev/.config/git/credentials", GIT_CREDENTIALS),
            ("/home/dev/.netrc", NETRC),
            ("/home/dev/.cargo/credentials.toml", REGISTRY),
            ("/home/dev/.pypirc", REGISTRY),
            ("/home/dev/.claude/.credentials.json", CLAUDE_LOGIN),
            ("/home/dev/.codex/auth.json", CODEX_LOGIN),
            ("/home/dev/.gemini/oauth_creds.json", GEMINI_LOGIN),
            ("/home/dev/.kube/config", KUBE),
            ("/home/dev/.docker/config.json", DOCKER),
            ("/home/dev/.config/gcloud/credentials.db", GCLOUD),
            ("/home/dev/.azure/msal_token_cache.json", AZURE),
            ("/home/dev/.electrum/wallets/default_wallet", WALLET),
            ("/home/dev/notes/vault.kdbx", PASSWORD_STORE),
            // ~/Library is an ordinary folder on Linux, but a password
            // database is protected anywhere in a home.
            ("/home/dev/Library/vault.kdbx", PASSWORD_STORE),
        ] {
            assert_eq!(linux(path), Some(want), "{path}");
        }
        for path in [
            // A macOS home means nothing on Linux, and the reverse.
            "/Users/dev/.aws/credentials",
            "/home/dev/.ssh/id_ed25519.pub",
            "/home/dev/.ssh/known_hosts",
            "/root/.ssh/config",
            "/home/.aws/credentials",
            "/rooted/.aws/credentials",
            "/srv/dev/.aws/credentials",
            "/home/dev/project/.npmrc",
            // macOS-only stores stay macOS-only.
            "/home/dev/Library/Keychains/login.keychain-db",
            "/home/dev/Library/Cookies/Cookies.binarycookies",
            "/home/dev/Library/Application Support/Google/Chrome/Default/Cookies",
            "/home/dev/Library/Application Support/Bitwarden/data.json",
        ] {
            assert_eq!(linux(path), None, "{path}");
        }
        for path in ["/home/dev/.aws/credentials", "/root/.ssh/id_rsa"] {
            assert_eq!(protected_on(Platform::MacOs, path), None, "{path}");
        }
        assert_eq!(protected_on(Platform::MacOs, "/Users/dev/Library/Keychains/login.keychain-db"), Some(LOGIN_KEYCHAIN));
    }

    /// The folders that hold protected files follow the platform's homes.
    #[test]
    fn linux_folders_that_hold_protected_files() {
        for (dir, want) in [
            ("/home", FOLDER),
            ("/home/dev", FOLDER),
            ("/root", FOLDER),
            ("/home/dev/.config", FOLDER),
            ("/home/dev/.ssh", SSH),
            ("/root/.aws", AWS),
            ("/home/dev/.config/gh", GH_HOSTS),
        ] {
            assert_eq!(holds_protected_on(Platform::Linux, dir), Some(want), "{dir}");
        }
        for dir in ["/Users", "/Users/dev", "/home/dev/Library/Keychains", "/home/dev/Library", "/srv"] {
            assert_eq!(holds_protected_on(Platform::Linux, dir), None, "{dir}");
        }
        assert_eq!(credential_folder_on(Platform::Linux, "/home/dev/.aws"), Some(AWS));
        assert_eq!(credential_folder_on(Platform::Linux, "/root/.ssh"), Some(SSH));
        assert_eq!(credential_folder_on(Platform::Linux, "/home/dev/.config"), None);
        assert_eq!(credential_folder_on(Platform::Linux, "/home/dev/Library/Keychains"), None);
        assert_eq!(credential_folder_on(Platform::MacOs, "/home/dev/.aws"), None);
        assert_eq!(holds_protected_on(Platform::MacOs, "/home/dev"), None);
    }

    /// On macOS root's home, `/private/var/root`, also by `/var/root`, is a
    /// home as `/root` is on Linux: root's SSH key and AWS files, and the
    /// folders that hold them, are refused to every session, root inside
    /// one included, and read by root outside every session; R-007, R-013
    /// and R-022 name its places too. The broker's hand-back folders stay
    /// those of the homes in `/Users`.
    #[test]
    fn roots_home_on_macos_is_a_home() {
        let mac = Platform::MacOs;
        let agent = tag();
        let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
        for root in ["/private/var/root", "/var/root", "/System/Volumes/Data/private/var/root", "/private/var/ROOT"] {
            for (rel, want) in [(".ssh/id_ed25519", SSH), (".ssh/deploy", SSH), (".aws/credentials", AWS), (".netrc", NETRC)] {
                let path = format!("{root}/{rel}");
                assert_eq!(protected_on(mac, &path), Some(want), "{path}");
                for t in [&agent, &script] {
                    let d = decide_open_on(mac, &path, Some(t), &Code::UNKNOWN, &[]);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(want.rule)), "{path}");
                }
                assert_eq!(decide_open_on(mac, &path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}: root outside every session");
            }
            for rel in [".ssh/id_ed25519.pub", ".ssh/config", ".ssh/known_hosts"] {
                assert_eq!(protected_on(mac, &format!("{root}/{rel}")), None, "{rel}");
            }
            assert_eq!(holds_protected_on(mac, root), Some(FOLDER), "{root}");
            assert_eq!(holds_protected_on(mac, &format!("{root}/.ssh")), Some(SSH), "{root}");
            assert_eq!(credential_folder_on(mac, &format!("{root}/.aws")), Some(AWS), "{root}");
            assert_eq!(agent_socket_on(mac, &format!("{root}/.ssh/agent/s.1")), Some(AGENT_SOCKET), "{root}");
            assert!(persist::planted_on(mac, &format!("{root}/.zshrc")).is_some(), "{root}");
            assert!(reads::secret_on(mac, &format!("{root}/.zsh_history")).is_some(), "{root}");
            let hand_back = format!("{root}/guard-broker-credentials-1797457583-50980-0123456789abcdef0123456789abcdef");
            assert_eq!(guarded_on(mac, &format!("{hand_back}/credentials.json")), None, "{root}");
            assert_eq!((holds_protected_on(mac, &hand_back), credential_folder_on(mac, &hand_back)), (None, None), "{root}");
        }
        for path in [
            "/private/var/rootx/.ssh/id_ed25519",
            "/private/var/db/root/.ssh/id_ed25519",
            "/private/root/.aws/credentials",
            "/var/empty/.aws/credentials",
            "/Users/root2/x/../../private/var/rooty/.netrc",
        ] {
            assert_eq!(protected_on(mac, path), None, "{path}");
        }
        assert_eq!(protected_on(Platform::Linux, "/private/var/root/.ssh/id_ed25519"), None, "macOS's alone");
        assert_eq!(protected_on(Platform::Linux, "/var/root/.ssh/id_ed25519"), None, "macOS's alone");
    }

    /// Outside every home only the system's own secrets are named (`system`,
    /// R-101), and each system's are its own. A path below
    /// `/etc` is read by either of its names on macOS, and by its own alone
    /// on Linux.
    #[test]
    fn outside_the_homes_only_the_systems_secrets_are_credentials() {
        for platform in [Platform::MacOs, Platform::Linux] {
            for path in [
                "/etc/shadow",
                "/private/etc/master.passwd",
                "/private/var/db/dslocal/nodes/Default/users/e2.plist",
                "/tmp/krb5cc_501",
                "/etc/ssl/private/site.key",
                "/opt/keys/id_ed25519",
            ] {
                let named = match platform {
                    Platform::Linux => matches!(path, "/etc/shadow" | "/tmp/krb5cc_501" | "/etc/ssl/private/site.key"),
                    _ => matches!(path, "/private/var/db/dslocal/nodes/Default/users/e2.plist" | "/tmp/krb5cc_501"),
                };
                assert_eq!(protected_on(platform, path).is_some(), named, "{platform:?} {path}");
                assert_eq!(guarded_on(platform, path).is_some(), named, "{platform:?} {path}");
            }
        }
        let below = |platform, path: &str| normalise(path).and_then(|p| below_etc(platform, &p).map(<[String]>::to_vec));
        let config = Some(vec!["ssh".to_owned(), "ssh_config".to_owned()]);
        assert_eq!(below(Platform::MacOs, "/private/etc/ssh/ssh_config"), config);
        assert_eq!(below(Platform::MacOs, "/etc/SSH/ssh_config"), config);
        assert_eq!(below(Platform::Linux, "/etc/ssh/ssh_config"), config);
        for (platform, path) in [
            (Platform::Linux, "/private/etc/ssh/ssh_config"),
            (Platform::MacOs, "/private/etcx/ssh_config"),
            (Platform::MacOs, "/Users/e2/etc/ssh_config"),
            (Platform::Linux, "/home/dev/etc/ssh_config"),
        ] {
            assert_eq!(below(platform, path), None, "{platform:?} {path}");
        }
    }

    /// With no code identity, as on Linux, where programs carry no
    /// signature Guard reads, every credential is refused to every session
    /// process: no consumer matches, and no signed agent owns its login.
    /// An agent that is a script still reads its own login through its own
    /// process, which lineage knows.
    #[test]
    fn with_no_code_identity_every_credential_is_refused_to_a_session() {
        let consumers = [
            Consumer::parse("ssh:platform:com.apple.ssh").unwrap(),
            Consumer::parse("aws:cdhash:0123456789abcdef0123456789abcdef01234567").unwrap(),
        ];
        let session = |kind| AgentTag { kind, ..tag() };
        for path in [
            "/home/dev/.ssh/id_ed25519",
            "/home/dev/.aws/credentials",
            "/home/dev/.npmrc",
            "/home/dev/.claude/.credentials.json",
            "/home/dev/.codex/auth.json",
        ] {
            let p = protected_on(Platform::Linux, path);
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript] {
                let d = decide_open_access(p, Some(&session(kind)), &Code::UNKNOWN, &consumers, false);
                assert_eq!(d.would, Verdict::Deny, "{path} {kind:?}");
            }
            assert_eq!(decide_open_access(p, None, &Code::UNKNOWN, &consumers, false).would, Verdict::Allow, "{path}");
        }
        let gemini = Code { agent_own: true, ..Code::UNKNOWN };
        let login = protected_on(Platform::Linux, "/home/dev/.gemini/oauth_creds.json");
        let d = decide_open_access(login, Some(&session(AgentKind::GeminiCli)), &gemini, &consumers, false);
        assert_eq!(d.would, Verdict::Allow);
    }

    /// A SHA-256 made up for these tests.
    const FILE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// What the Linux daemon reads of `/usr/bin/git` when all is well.
    fn git_file() -> FileFacts<'static> {
        FileFacts {
            path: "/usr/bin/git",
            sha256: parse_hex(FILE_SHA),
            roots_alone: true,
            traced: false,
            foreign_code: false,
        }
    }

    fn with_file(f: FileFacts<'static>) -> Code<'static> {
        Code { file: Some(f), ..Code::UNKNOWN }
    }

    /// A consumer named by its file, for Linux, opens its credential only
    /// as that exact file, with the recorded digest, while it and every
    /// folder above it are root's alone, with no tracer and no code in it
    /// that root does not own alone.
    #[test]
    fn a_packaged_file_is_its_credentials_consumer_only_at_its_path_with_its_digest() {
        let git = Consumer::parse(&format!("git:file:/usr/bin/git:sha256:{FILE_SHA}")).unwrap();
        assert_eq!(git.credential, Credential::GitCredentials);
        assert_eq!(git.identity, Identity::File { path: "/usr/bin/git".into(), sha256: parse_hex(FILE_SHA).unwrap() });
        let cs = [git];
        let t = tag();
        let key = protected_on(Platform::Linux, "/home/dev/.git-credentials");
        let d = decide_open_access(key, Some(&t), &with_file(git_file()), &cs, false);
        assert_eq!((d.would, d.rule, d.reason), (Verdict::Allow, Some("R-004"), "the credential's own consumer, by code identity"));
        let good = git_file();
        for (why, f) in [
            ("a byte-identical copy in the home folder", FileFacts { path: "/home/dev/git-copy", roots_alone: false, ..good }),
            ("a byte-identical copy root put elsewhere", FileFacts { path: "/opt/tools/git", ..good }),
            ("the path in another case", FileFacts { path: "/usr/bin/GIT", ..good }),
            ("the path spelt otherwise", FileFacts { path: "/usr/bin//git", ..good }),
            ("a folder above it others can write", FileFacts { roots_alone: false, ..good }),
            ("a changed digest", FileFacts { sha256: Some([0xee; 32]), ..good }),
            ("no digest computed", FileFacts { sha256: None, ..good }),
            ("a tracer", FileFacts { traced: true, ..good }),
            ("a library or loader variable others could write", FileFacts { foreign_code: true, ..good }),
        ] {
            assert_eq!(decide_open_access(key, Some(&t), &with_file(f), &cs, false).would, Verdict::Deny, "{why}");
        }
        // A program no file consumer names has no facts read at all.
        assert_eq!(decide_open_access(key, Some(&t), &Code::UNKNOWN, &cs, false).would, Verdict::Deny);
        // Its own credential only, never written from a session, and the
        // developer's own opens untouched.
        let aws = protected_on(Platform::Linux, "/home/dev/.aws/credentials");
        assert_eq!(decide_open_access(aws, Some(&t), &with_file(good), &cs, false).would, Verdict::Deny);
        assert_eq!(decide_open_access(key, Some(&t), &with_file(good), &cs, true).would, Verdict::Deny);
        let d = decide_open_access(key, None, &with_file(FileFacts { traced: true, ..good }), &cs, false);
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-004")));
        // ssh bound by its file is no consumer of the SSH keys, which
        // sessions use only through the developer's agent.
        let ssh = [Consumer::parse(&format!("ssh:file:/usr/bin/ssh:sha256:{FILE_SHA}")).unwrap()];
        let ssh_key = protected_on(Platform::Linux, "/home/dev/.ssh/id_ed25519");
        let bound_ssh = with_file(FileFacts { path: "/usr/bin/ssh", ..good });
        assert!(ssh[0].matches(&bound_ssh));
        let d = decide_open_access(ssh_key, Some(&t), &bound_ssh, &ssh, false);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-002")));
        // The identity alone, as an exception's tool is judged, refuses a
        // tracer but leaves foreign code to the consumer's own check, as on
        // macOS it leaves a `DYLD_` variable.
        assert!(cs[0].identity.matches(&with_file(FileFacts { foreign_code: true, ..good })));
        assert!(!cs[0].identity.matches(&with_file(FileFacts { traced: true, ..good })));
    }

    /// Apple's three kinds of identity match, and a file's
    /// identity never matches code by its signature alone.
    #[test]
    fn signed_identities_are_unchanged_beside_a_files() {
        let mac = consumers();
        let t = tag();
        let key = protected("/Users/e2/.git-credentials");
        let git = code("com.apple.git", None, true, GIT_CDHASH);
        assert_eq!(decide_open_access(key, Some(&t), &git, &mac, false).would, Verdict::Allow);
        assert_eq!(decide_open_access(key, Some(&t), &with_file(git_file()), &mac, false).would, Verdict::Deny);
        let debugged = Code { cs_flags: CS_VALID | CS_DEBUGGED, ..git };
        assert_eq!(decide_open_access(key, Some(&t), &debugged, &mac, false).would, Verdict::Deny);
        let file = Consumer::parse(&format!("git:file:/usr/bin/git:sha256:{FILE_SHA}")).unwrap();
        assert!(!file.matches(&git));
        assert!(!file.identity.matches(&Code { cs_flags: CS_VALID, ..Code::UNKNOWN }));
    }

    #[test]
    fn file_consumer_specs_parse_and_bad_ones_are_refused() {
        let upper = Consumer::parse(&format!("git:file:/usr/lib/git-core/git:sha256:{}", FILE_SHA.to_uppercase())).unwrap();
        assert_eq!(upper.credential, Credential::GitCredentials);
        assert_eq!(upper.identity, Identity::File { path: "/usr/lib/git-core/git".into(), sha256: parse_hex(FILE_SHA).unwrap() });
        // Split from the right, so a path may hold a colon.
        let colon = Consumer::parse(&format!("aws:file:/opt/a:b/aws:sha256:{FILE_SHA}")).unwrap();
        assert!(matches!(colon.identity, Identity::File { ref path, .. } if path == "/opt/a:b/aws"));
        assert_eq!(sha256_hex(&parse_hex(FILE_SHA).unwrap()), FILE_SHA);
        let md5 = &FILE_SHA[..32];
        for bad in [
            format!("ssh:file:usr/bin/ssh:sha256:{FILE_SHA}"),
            format!("ssh:file:/usr/bin/../bin/ssh:sha256:{FILE_SHA}"),
            format!("ssh:file:/usr/bin/./ssh:sha256:{FILE_SHA}"),
            format!("ssh:file:/usr//bin/ssh:sha256:{FILE_SHA}"),
            format!("ssh:file:/usr/bin/ssh/:sha256:{FILE_SHA}"),
            format!("ssh:file:/:sha256:{FILE_SHA}"),
            format!("ssh:file:/usr/bin/ssh:md5:{md5}"),
            format!("ssh:file:/usr/bin/ssh:sha256:{}", &FILE_SHA[..62]),
            format!("ssh:file:/usr/bin/ssh:{FILE_SHA}"),
            "ssh:file:/usr/bin/ssh".to_owned(),
            format!("curl:file:/usr/bin/curl:sha256:{FILE_SHA}"),
        ] {
            assert!(Consumer::parse(&bad).is_err(), "{bad}");
        }
    }

    /// On Linux an SSH agent's socket is known only at OpenSSH's place in
    /// each home; launchd's, the per-user temporary folders and the agents
    /// under `~/Library` are macOS's.
    #[test]
    fn linux_agent_sockets_are_known_in_each_home_alone() {
        for p in ["/home/dev/.ssh/agent/s.AbC.agent.XyZ", "/root/.ssh/agent/s.1"] {
            assert_eq!(agent_socket_on(Platform::Linux, p), Some(AGENT_SOCKET), "{p}");
        }
        for p in [
            "/home/dev/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
            "/home/dev/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh",
            "/private/var/run/com.apple.launchd.x/Listeners",
            "/private/var/folders/zz/abc/T/ssh-x/agent.1",
            "/Users/e2/.ssh/agent/s.1",
            "/home/dev/.ssh/agent",
        ] {
            assert_eq!(agent_socket_on(Platform::Linux, p), None, "{p}");
        }
        assert_eq!(agent_socket_on(Platform::MacOs, "/home/dev/.ssh/agent/s.1"), None);
        assert_eq!(agent_socket_on(Platform::MacOs, "/Users/e2/.ssh/agent/s.1"), Some(AGENT_SOCKET));
    }

    /// `guarded` and the open, move and rename decisions read the homes and
    /// places of the system named, so a replay of a recorded log can name
    /// the one it was recorded on: another system's home is no home.
    #[test]
    fn the_decisions_a_replay_makes_read_the_named_systems_homes() {
        let t = tag();
        let none = Code::UNKNOWN;
        let ruled = |d: Decision| (d.would, d.rule);
        for (platform, home, other) in [(Platform::MacOs, "/Users/dev", "/home/dev"), (Platform::Linux, "/home/dev", "/Users/dev")] {
            let (aws, ssh) = (format!("{home}/.aws/credentials"), format!("{home}/.ssh"));
            assert_eq!(guarded_on(platform, &aws), Some(AWS), "{platform:?}");
            assert_eq!(guarded_on(platform, &format!("{home}/.ssh/agent/s.1")), Some(AGENT_SOCKET), "{platform:?}");
            assert_eq!(ruled(decide_open_on(platform, &aws, Some(&t), &none, &[])), (Verdict::Deny, Some("R-001")), "{platform:?}");
            assert_eq!(ruled(decide_move_on(platform, &aws, "/tmp/x", false, Some(&t), &none, &[])), (Verdict::Deny, Some("R-001")), "{platform:?}");
            assert_eq!(ruled(decide_rename_on(platform, &ssh, "/tmp/x", true, Some(&t), &none, &[])), (Verdict::Deny, Some("R-002")), "{platform:?}");
            let (aws, ssh) = (format!("{other}/.aws/credentials"), format!("{other}/.ssh"));
            assert_eq!(guarded_on(platform, &aws), None, "{platform:?}");
            assert_eq!(ruled(decide_open_on(platform, &aws, Some(&t), &none, &[])), (Verdict::Allow, None), "{platform:?}");
            assert_eq!(ruled(decide_move_on(platform, &aws, "/tmp/x", false, Some(&t), &none, &[])), (Verdict::Allow, None), "{platform:?}");
            assert_eq!(ruled(decide_rename_on(platform, &ssh, "/tmp/x", true, Some(&t), &none, &[])), (Verdict::Allow, None), "{platform:?}");
        }
    }

    /// R-011 on Linux, where programs carry no signature: an agent macOS
    /// knows by its signature owns its login as an agent that is a script
    /// does, by being its session's own agent process, in a session of its
    /// kind, started with no loader variable. Any other process of the
    /// session, another agent's own process, a script's session and a
    /// process outside any session are not the owner; the last reads it as
    /// the developer, its rule recorded. A second session of the same agent
    /// owns it too, as on macOS, since the login is the account's, not the
    /// session's. macOS is unchanged: there such an agent owns it only by
    /// its signature.
    #[test]
    fn on_linux_a_signed_agent_owns_its_login_by_its_own_process() {
        let session = |kind| AgentTag { kind, ..tag() };
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        let not_own = Code::UNKNOWN;
        let open = |platform, p: Protected, kind, code: &Code<'_>, writes| {
            let d = decide_open_access_on(platform, Some(p), Some(&session(kind)), code, &[], writes);
            (d.would, d.rule)
        };
        let owned = (Verdict::Allow, None);
        let refused = |p: Protected| (Verdict::Deny, Some(p.rule));
        for (p, kind) in [
            (CLAUDE_LOGIN, AgentKind::ClaudeCode),
            (CODEX_LOGIN, AgentKind::Codex),
            (COPILOT_CLI_LOGIN, AgentKind::CopilotCli),
            (OPENCODE_LOGIN, AgentKind::OpenCode),
            (GEMINI_LOGIN, AgentKind::GeminiCli),
            (AIDER_LOGIN, AgentKind::Aider),
        ] {
            assert_eq!(open(Platform::Linux, p, kind, &own, false), owned, "{kind:?} reads its own login");
            assert_eq!(open(Platform::Linux, p, kind, &own, true), owned, "{kind:?} renews its own login");
            assert_eq!(open(Platform::Linux, p, kind, &not_own, false), refused(p), "{kind:?}: another process of its session");
            assert_eq!(open(Platform::Linux, p, kind, &Code { dyld_env: true, ..own }, false), refused(p), "{kind:?}: a loader variable");
            assert_eq!(open(Platform::Linux, p, AgentKind::InstallScript, &own, false), refused(p), "{kind:?}: a script's session");
            let other = if kind == AgentKind::Codex { AgentKind::ClaudeCode } else { AgentKind::Codex };
            assert_eq!(open(Platform::Linux, p, other, &own, false), refused(p), "{kind:?}: another agent's own process");
            // The developer, outside any session.
            let d = decide_open_access_on(Platform::Linux, Some(p), None, &own, &[], false);
            assert_eq!((d.would, d.rule), (Verdict::Allow, Some(p.rule)), "{kind:?}: outside any session");
        }
        // A second Claude Code session's own process.
        let second = AgentTag { session: "9.9".into(), root_token: ProcessToken::for_test(9, 9), ..session(AgentKind::ClaudeCode) };
        assert_eq!(decide_open_access_on(Platform::Linux, Some(CLAUDE_LOGIN), Some(&second), &own, &[], false).would, Verdict::Allow);
        // The editor plugins' Copilot token has no owner.
        assert_eq!(open(Platform::Linux, COPILOT_LOGIN, AgentKind::CopilotCli, &own, false), refused(COPILOT_LOGIN));
        // On macOS, by signature alone.
        assert_eq!(open(Platform::MacOs, CLAUDE_LOGIN, AgentKind::ClaudeCode, &own, false), refused(CLAUDE_LOGIN));
        assert_eq!(decide_open_access(Some(CLAUDE_LOGIN), Some(&session(AgentKind::ClaudeCode)), &own, &[], false).would, Verdict::Deny);
        assert_eq!(open(Platform::MacOs, GEMINI_LOGIN, AgentKind::GeminiCli, &own, false), owned);
    }
}
