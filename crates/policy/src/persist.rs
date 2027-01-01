//! Persistence and planting, rule R-013. A file that would run code later,
//! outside the session that wrote it, may not be created, written, renamed
//! onto, linked onto or truncated from a session: startup items, the Login
//! Items stores, cron's tables and at's jobs, shell profiles,
//! `~/.ssh/authorized_keys` and `authorized_keys2`, which Linux's sshd reads
//! beside it by default (macOS's reads the first alone, as shipped, so
//! holding the second there is cover only), `~/.ssh/rc` and SSH's
//! configuration,
//! git's configuration and hooks, agent, editor and tool settings,
//! the files agents read as their instructions, `CLAUDE.md` and `AGENTS.md`
//! among them, which scripts alone are refused ([`steering`]), but for
//! Copilot's; the agents' skills, custom commands, subagents and
//! plugins, IDE extensions, CI workflows, programs in the folders
//! on the developer's PATH, the code those programs run where package
//! managers install it, the folders macOS programs look for a library in, and
//! Python's start-up files. Nor may a folder or a
//! symbolic link be put where it would put such files in place
//! ([`decide_put`]), one be hard-linked, which gives it a name to be written
//! by, or one be renamed away.
//!
//! Install and build scripts and the self-test are refused everywhere, but
//! for a script inside its own project among installed code, as a global
//! package's install script builds in its own folder, and for one in a
//! temporary folder its own session made ([`Trees`]). An agent session is
//! refused the global files; the project-relative ones (agent, editor and
//! tool settings, instruction files, git hooks, CI workflows and IDE
//! extensions) it may write inside its own project, where agents edit them
//! as ordinary work, and each such write is told to the developer. So it
//! may write in the top folder of its repository ([`Own`]), and, told once,
//! in a tree its session made ([`Trees`]). An
//! agent's own program, by code identity, may write its own settings, told
//! likewise, and its own state file silently. A program an agent puts on
//! the PATH, or installed code it writes, as installing a tool does, is let
//! through and told, once per session and folder ([`told_once_by`]).
//! Outside any session nothing here applies. No exception or pause
//! uncovers this rule.
//!
//! The places coding agents load skills, custom commands, subagents and
//! plugins from ([`AGENT_PLACES`]) are treated as agent settings are. A
//! home's are global, refused to every script and to every agent but their
//! owner; a project's are matched in any folder, so an agent's write inside
//! its own project is told. A file in such a place is that place's,
//! whatever its name: a skill's scripts and a plugin's hooks and code run,
//! not only its instructions. Each place has one owner, whose own program
//! writing it, as an agent installing a plugin or syncing a skill does, is
//! let through and told once per session and place, the place being the
//! entry's folder and not each file in it ([`agent_place`], [`Told`]), since
//! an agent may rewrite its plugin store by many renames. The
//! owner is the agent whose folder the place lies in. `.claude` is Claude
//! Code's, `.codex` Codex's, `.cursor` Cursor's agent's, `.gemini` Gemini
//! CLI's, `.copilot` and a project's `.github` Copilot CLI's,
//! `.config/opencode` and `.opencode` OpenCode's, `.kiro` and a project's
//! `.amazonq` Kiro CLI's, `.cline` Cline's and `.openclaw` OpenClaw's. A
//! place that other agents
//! load too stays its folder's agent's alone: Cursor's agent loads
//! `~/.codex/skills`, where Codex's own program opens the skills it brings
//! and Cursor's agent, Copilot CLI and OpenCode load `.claude/skills`.
//! `.agents/skills`, named for no agent, is Codex's: its vendor documents it as
//! Codex's place for skills, which the others load beside their own
//! (`crates/guard/src/loads.rs`). A signed owner is known by its code identity
//! ([`crate::owns`]); the others, Cursor's agent and Gemini CLI among them, by
//! being their session's own agent process ([`Code::agent_own`]), as Gemini CLI
//! is for its login. The settings of the agents known so
//! ([`AGENT_SETTINGS`]) have the same owners. An owner's install that writes
//! through another program,
//! such as git, is that program's write. A project's places are not looked for
//! inside a home folder's agent folders, such as `~/.codex`, where only the
//! home's places count: git, in Codex's session, clones a repository of plugins
//! that holds an `.agents/skills` folder into `~/.codex/.tmp`
//!
//! The list is a denylist of the common places, not every file that some
//! program runs later.
//!
//! The places are per platform (`crate::Platform`, through the `_on` forms;
//! the others read the host's). The files a tool keeps in a home folder,
//! and those matched by their place in any folder, are the same on Linux,
//! in `/home/NAME` and `/root`, as on macOS, bash's and zsh's other start
//! and logout files among them ([`OTHER_PROFILES`]). Linux adds its own,
//! each from its manual: in each home the user's systemd units and the
//! environment their manager gives them, the desktop's autostart
//! entries, fish's vendor folders, `~/.pam_environment` and the X session's
//! files ([`linux_home_planted`]); and outside the homes, root's to write,
//! `/usr/local/bin` and `/usr/local/sbin`, npm's global packages in
//! `/usr/local/lib/node_modules`, the system's systemd units, autostart entries
//! and shell start files, cron's and at's spools and tables, git's system
//! configuration and the agents' system settings ([`linux_system_planted`]).
//! Startup items, the Login Items stores, Homebrew's folders, macOS's cron and
//! at spools and everything under `~/Library` are macOS's alone.

mod starts;
mod steering;
mod trees;
pub use starts::{in_every_home, starts_by_itself_on_linux};
pub use trees::{Put, Settled, There, Trees, is_agent};

use model::{AgentKind, AgentTag, Verdict};

use crate::browsers::{LINUX_CHROMIUM, LINUX_GECKO, MACOS_CHROMIUM, MACOS_GECKO};
use crate::{below_home, tamper, Bounded, Code, Credential, Decision, Platform, Protected, Tier, RULES};

pub const RULE: &str = "R-013";

/// The rule as a protected thing; [`protected_for`] gives each file's own
/// wording.
pub const PLANTING: Protected = Protected {
    rule: RULE,
    what: "startup or settings file",
    credential: Credential::Persistence,
    tier: Tier::Zero,
};

/// A file that runs code later, and how the rule treats it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Planted {
    pub what: &'static str,
    /// Inside a session's project an agent may write it, told: one matched
    /// by its place in any folder rather than by a fixed path, or an IDE
    /// extension.
    pub project_relative: bool,
    /// The agent whose own file this is ([`Owner`]).
    pub owner: Option<Owner>,
    /// The owner's own state, which it rewrites as it runs.
    pub state: bool,
    /// In a place an agent loads skills, commands, subagents or plugins
    /// from ([`AGENT_PLACES`]), or a folder of such places.
    pub loaded: bool,
    /// A program in a folder on the developer's PATH, which runs when its
    /// name is typed: refused to scripts, and let through and told to
    /// agents, which install programs as ordinary work.
    pub on_path: bool,
    /// Code a program on the PATH runs, where a package manager installs
    /// it, or Python's start-up code ([`installed_top`]): as a program on
    /// the PATH, but a script may write it inside its own project.
    pub installed: bool,
    /// A place of ATT&CK's persistence techniques, which the developer,
    /// the system and its package managers may write often: an answer made
    /// late, without lineage, refuses a write here unless the requester is
    /// shown to be outside every session, and counts or logs one let through.
    pub late_session_only: bool,
    /// Refused to a script alone: any other session writes it as the
    /// developer does, and nothing is told ([`steering`]).
    pub scripts_only: bool,
}

const fn global(what: &'static str) -> Planted {
    Planted { what, project_relative: false, owner: None, state: false, loaded: false, on_path: false, installed: false, late_session_only: false, scripts_only: false }
}

/// `p`, refused late only to a session ([`Planted::late_session_only`]).
const fn late_session(p: Planted) -> Planted {
    Planted { late_session_only: true, ..p }
}

const fn local(what: &'static str) -> Planted {
    Planted { project_relative: true, ..global(what) }
}

const fn program(what: &'static str) -> Planted {
    Planted { on_path: true, ..global(what) }
}

const fn installed(what: &'static str) -> Planted {
    Planted { installed: true, ..global(what) }
}

/// What a read of a place does, which decides whether it is refused while
/// the record of held files cannot be read, when every place is held
/// ([`Planted::reading`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// A read of it is refused with a write and a run: what a reader takes
    /// from it chooses what code runs or where code comes from, so a plant
    /// held before the record was lost takes effect when it is read. A shell
    /// reads its start files by running them, an interpreter its scripts,
    /// the loader its preloads, systemd its units, a browser the manifest of
    /// a program it starts, a package manager the sources it installs from
    /// and the keys it trusts, and `modprobe` the list that says where a
    /// module's file is. Every place is this, and a kind not declared is
    /// taken as this.
    Runs,
    /// A read of it is let through while only a write and a run are refused.
    /// No kind is declared so: a kind may be moved here only for a reviewed
    /// reason that nothing a reader takes from it chooses what code runs or
    /// where code comes from.
    Data,
}

/// Declares each kind of file that runs code later, with what a read of it
/// does. A kind declared here has its class beside it. A kind that is not,
/// such as one written inline as a string literal, is taken as
/// [`Reading::Runs`].
macro_rules! file_kinds {
    ($($name:ident = $what:literal, $reading:ident;)*) => {
        $(const $name: &str = $what;)*

        /// Every kind of file that runs code later, with what a read of it
        /// does.
        pub const FILE_KINDS: &[(&str, Reading)] = &[$(($name, Reading::$reading)),*];
    };
}

/// What a read of a file of kind `what` does: [`Reading::Runs`] for any kind
/// that is not declared.
pub fn reading_of(what: &str) -> Reading {
    reading_in(FILE_KINDS, what)
}

/// What a read of a file of kind `what` does, by `kinds`.
fn reading_in(kinds: &[(&str, Reading)], what: &str) -> Reading {
    kinds.iter().find(|(kind, _)| *kind == what).map_or(Reading::Runs, |(_, reading)| *reading)
}

impl Planted {
    /// Whether this is the settings of a security tool or a firewall.
    pub fn watches(&self) -> bool {
        self.what == SECURITY_TOOL || self.what == FIREWALL
    }

    /// What a read of this file does.
    pub fn reading(&self) -> Reading {
        reading_of(self.what)
    }
}

file_kinds! {
    STARTUP = "startup item", Runs;
    PROFILE = "shell profile", Runs;
    SSH_LOGIN = "SSH login file", Runs;
    SSH_CONFIG = "SSH configuration", Runs;
    GIT_CONFIG = "git configuration", Runs;
    GIT_HOOK = "git hook", Runs;
    SETTINGS = "agent or editor settings", Runs;
    TOOL = "tool settings", Runs;
    INSTRUCTIONS = "agent instructions", Runs;
    PROGRAM = "program on the PATH", Runs;
    INSTALLED = "installed program code", Runs;
    LIBRARY = "shared library", Runs;
    DOCK = "Dock's list of applications", Runs;
    CRATE_SOURCE = "downloaded crate source", Runs;
    PYTHON_START = "Python start-up code", Runs;
    LOGIN_ITEMS = "Login Items store", Runs;
    EXTENSION = "IDE extension", Runs;
    WORKFLOW = "CI workflow", Runs;
    SCHEDULED = "cron or at job", Runs;
    SYSTEMD_UNIT = "systemd unit", Runs;
    CLAUDE_BUILD = "Claude Code's own build", Runs;
    SYSTEM_START = "system start-up file", Runs;
    DESKTOP = "desktop entry or service", Runs;
    MAILCAP = "mail reader's handlers for file types", Runs;
    MESSAGING_HOST = "browser's native messaging host", Runs;
    HANDLER_CHOICES = "browser's or mail reader's handler choices", Runs;
    BROWSER_SETTINGS = "browser profile's settings", Runs;
    BROWSER_EXTENSION = "browser extension", Runs;
    BROWSER_POLICY = "browser policy", Runs;
    BOOT = "kernel module or boot image file", Runs;
    PACKAGE = "package manager's hooks or settings", Runs;
    PAM = "PAM configuration", Runs;
    AUTHORISATION = "authorisation plug-in or rule", Runs;
    KERNEL_EXTENSION = "kernel or system extension", Runs;
    MANAGED_PREFERENCES = "managed preferences", Runs;
    NSS_DATABASE = "browser's certificate and module database", Runs;
    AGENT_PACKAGE = "an agent's own npm package", Runs;
    AGENT_PROGRAM = "a coding agent's own program", Runs;
    NODE_FOR_AGENTS = "Node.js a version manager installed", Runs;
    AUTOSTART = "autostart entry", Runs;
    ENVIRONMENT = "login environment file", Runs;
    SKILL = "agent skill", Runs;
    COMMAND = "agent command", Runs;
    SUBAGENT = "subagent", Runs;
    PLUGIN = "agent plugin", Runs;
    CLAUDE_STATE = "Claude Code's own settings", Runs;
    MODULE_LIST = "kernel module list", Runs;
    MODULES_LOADED = "list of kernel modules loaded at boot", Runs;
    PACKAGE_SOURCES = "package manager's sources or keys", Runs;
    SUDO_SETTINGS = "sudo settings", Runs;
    SSH_SYSTEM = "SSH server or client settings", Runs;
    TRUST_SOURCE = "trust store source", Runs;
    POWER_SETTINGS = "power settings", Runs;
    SECURITY_TOOL = "security tool settings", Runs;
    FIREWALL = "firewall settings", Runs;
    MAIL_TRANSPORT = "mail transport settings", Runs;
    WEB_CODE = "web server's code", Runs;
    BACKUP_SETTINGS = "backup or snapshot settings", Runs;
}

/// Postfix's tables of where mail goes and what is done to it, by their usual
/// names in `/etc/postfix`.
const POSTFIX_TABLES: [&str; 10] = ["transport", "access", "virtual", "canonical", "relocated", "generic", "header_checks", "body_checks", "milter_header_checks", "mime_header_checks"];

/// The files depmod makes beside the modules of one kernel (depmod(8)),
/// named exactly, so that a kernel module whose name begins `modules.` is
/// not taken for one.
const MODULE_LISTS: [&str; 15] = [
    "modules.dep",
    "modules.dep.bin",
    "modules.alias",
    "modules.alias.bin",
    "modules.softdep",
    "modules.weakdep",
    "modules.weakdep.bin",
    "modules.symbols",
    "modules.symbols.bin",
    "modules.builtin",
    "modules.builtin.bin",
    "modules.builtin.alias.bin",
    "modules.builtin.modinfo",
    "modules.devname",
    "modules.order",
];

const CLAUDE_BUILD_FOLDER: &str = "folder of Claude Code's own builds";
const SYSTEM_START_FOLDER: &str = "folder of system start-up files";
const DESKTOP_FOLDER: &str = "folder of desktop entries or services";
const MESSAGING_HOST_FOLDER: &str = "folder of a browser's native messaging hosts";
const BROWSER_FOLDER: &str = "folder of a browser's extensions, settings or policies";
const BOOT_FOLDER: &str = "folder of kernel modules or boot image files";
const PACKAGE_FOLDER: &str = "folder of a package manager's scripts, sources or keys";
const PAM_FOLDER: &str = "folder of PAM configuration";
const AUTHORISATION_FOLDER: &str = "folder of authorisation plug-ins";
const KERNEL_EXTENSION_FOLDER: &str = "folder of kernel or system extensions";
const MANAGED_PREFERENCES_FOLDER: &str = "folder of managed preferences";
const AGENT_PACKAGE_FOLDER: &str = "folder of an agent's own npm package";
const AGENT_PROGRAM_FOLDER: &str = "folder of a coding agent's own program";
const NODE_FOLDER: &str = "folder of Node.js a version manager installed";
const SYSTEMD_FOLDER: &str = "folder of systemd units";
const AUTOSTART_FOLDER: &str = "folder of autostart entries";
const ENVIRONMENT_FOLDER: &str = "folder of login environment files";
const SYSTEM_SETTINGS_FOLDER: &str = "folder of the system's security, power, firewall or mail settings";
const WEB_FOLDER: &str = "folder of a web server's code";

const ABOVE: &str = "folder holding startup or settings files";
const STARTUP_FOLDER: &str = "folder of startup items";
const PROFILE_FOLDER: &str = "folder of shell profiles";
const SSH_FOLDER: &str = "folder of SSH login files";
const GIT_CONFIG_FOLDER: &str = "folder of git configuration";
const GIT_HOOK_FOLDER: &str = "folder of git hooks";
const SETTINGS_FOLDER: &str = "folder of agent or editor settings";
const INSTRUCTIONS_FOLDER: &str = "folder of agent instructions";
const PROGRAM_FOLDER: &str = "folder of programs on the PATH";
const TOOL_FOLDER: &str = "folder of tool settings";
const INSTALLED_FOLDER: &str = "folder of installed program code";
const LIBRARY_FOLDER: &str = "folder of shared libraries";
const CRATE_SOURCE_FOLDER: &str = "folder of downloaded crate source";
const PYTHON_START_FOLDER: &str = "folder of Python start-up code";
const LOGIN_ITEMS_FOLDER: &str = "folder of the Login Items store";
const EXTENSION_FOLDER: &str = "folder of IDE extensions";
const WORKFLOW_FOLDER: &str = "folder of CI workflows";
const GITHUB_FOLDER: &str = "folder of agent instructions or CI workflows";
const SCHEDULED_FOLDER: &str = "folder of cron or at jobs";
const SKILL_FOLDER: &str = "folder of agent skills";
const COMMAND_FOLDER: &str = "folder of agent commands";
const SUBAGENT_FOLDER: &str = "folder of subagents";
const PLUGIN_FOLDER: &str = "folder of agent plugins";
const LOADS_ABOVE: &str = "folder of agent skills, commands, subagents or plugins";

/// What a coding agent loads from one of its places beyond its settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loads {
    Skills,
    /// Custom commands, which Codex calls prompts.
    Commands,
    /// Subagents, which Codex, Copilot CLI and OpenCode call agents.
    Subagents,
    /// Plugins, which Gemini CLI calls extensions.
    Plugins,
}

impl Loads {
    /// A file in such a place, in words.
    pub fn what(self) -> &'static str {
        match self {
            Loads::Skills => SKILL,
            Loads::Commands => COMMAND,
            Loads::Subagents => SUBAGENT,
            Loads::Plugins => PLUGIN,
        }
    }

    /// Such a place, or a folder in it, in words.
    pub fn folder(self) -> &'static str {
        match self {
            Loads::Skills => SKILL_FOLDER,
            Loads::Commands => COMMAND_FOLDER,
            Loads::Subagents => SUBAGENT_FOLDER,
            Loads::Plugins => PLUGIN_FOLDER,
        }
    }
}

/// The agent whose own program may write a file as its own: told, or for
/// its state ([`Planted::state`]) silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A signed agent, by its code identity, as for its login
    /// ([`crate::owns`]).
    Signed(Credential),
    /// An agent that is a script, by being its session's own agent process
    /// ([`Code::agent_own`]) in a session of its kind, and not started with
    /// a `DYLD_` variable: as Gemini CLI is known for its login
    /// ([`crate::agent_owns`]).
    Script(AgentKind),
}

impl Owner {
    /// Whether `code`, in the session `tag`, is this agent's own program. On
    /// Linux, where programs carry no signature Guard reads, a signed agent
    /// is known as an agent that is a script is: by being its session's own
    /// agent process, in a session of its kind.
    fn is(self, platform: Platform, tag: &AgentTag, code: &Code<'_>) -> bool {
        let own_process = |kind| code.agent_own && code.may_stand() && tag.kind == kind;
        match self {
            Owner::Signed(c) => crate::owns(c, code) || (platform == Platform::Linux && crate::signed_owner_kind(c).is_some_and(own_process)),
            Owner::Script(kind) => own_process(kind),
        }
    }
}

const CLAUDE: Owner = Owner::Signed(Credential::ClaudeLogin);
const CODEX: Owner = Owner::Signed(Credential::CodexLogin);
const CURSOR: Owner = Owner::Script(AgentKind::CursorAgent);
const GEMINI: Owner = Owner::Script(AgentKind::GeminiCli);
const COPILOT: Owner = Owner::Signed(Credential::CopilotCliLogin);
const OPENCODE: Owner = Owner::Signed(Credential::OpenCodeLogin);
const KIRO: Owner = Owner::Script(AgentKind::KiroCli);
const CLINE: Owner = Owner::Script(AgentKind::Cline);
const OPENCLAW: Owner = Owner::Script(AgentKind::OpenClaw);

/// A place a coding agent loads skills, custom commands, subagents or
/// plugins from, each of which runs code or steers the agent later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPlace {
    /// Its folder, below a home folder or, for a project's own, below any
    /// folder: its components in lower case, joined by `/`.
    pub at: &'static str,
    /// A project's own, rather than a home folder's.
    pub project: bool,
    pub loads: Loads,
    pub owner: Owner,
}

const fn in_home(at: &'static str, loads: Loads, owner: Owner) -> AgentPlace {
    AgentPlace { at, project: false, loads, owner }
}

const fn in_project(at: &'static str, loads: Loads, owner: Owner) -> AgentPlace {
    AgentPlace { at, project: true, loads, owner }
}

/// The places each agent's vendor documents for skills, commands,
/// subagents and plugins, as `guard exposure`'s inventory lists them with
/// their sources (`crates/guard/src/loads.rs`, whose tests keep the two in
/// step), and the owner of each (the module's comment). The home folders
/// are the same on Linux as on macOS.
pub const AGENT_PLACES: [AgentPlace; 57] = [
    // Claude Code: its installed plugins are in `plugins/cache`.
    in_home(".claude/skills", Loads::Skills, CLAUDE),
    in_home(".claude/commands", Loads::Commands, CLAUDE),
    in_home(".claude/agents", Loads::Subagents, CLAUDE),
    in_home(".claude/plugins", Loads::Plugins, CLAUDE),
    in_project(".claude/skills", Loads::Skills, CLAUDE),
    in_project(".claude/commands", Loads::Commands, CLAUDE),
    in_project(".claude/agents", Loads::Subagents, CLAUDE),
    // Codex CLI.
    in_home(".agents/skills", Loads::Skills, CODEX),
    in_home(".codex/prompts", Loads::Commands, CODEX),
    in_home(".codex/agents", Loads::Subagents, CODEX),
    in_home(".codex/plugins", Loads::Plugins, CODEX),
    in_project(".agents/skills", Loads::Skills, CODEX),
    in_project(".codex/agents", Loads::Subagents, CODEX),
    // Cursor's agent, which loads Codex's `.codex/skills` too.
    in_home(".cursor/skills", Loads::Skills, CURSOR),
    in_home(".codex/skills", Loads::Skills, CODEX),
    in_home(".cursor/agents", Loads::Subagents, CURSOR),
    in_project(".cursor/skills", Loads::Skills, CURSOR),
    in_project(".codex/skills", Loads::Skills, CODEX),
    in_project(".cursor/agents", Loads::Subagents, CURSOR),
    // Gemini CLI.
    in_home(".gemini/skills", Loads::Skills, GEMINI),
    in_home(".gemini/commands", Loads::Commands, GEMINI),
    in_home(".gemini/agents", Loads::Subagents, GEMINI),
    in_home(".gemini/extensions", Loads::Plugins, GEMINI),
    in_project(".gemini/skills", Loads::Skills, GEMINI),
    in_project(".gemini/commands", Loads::Commands, GEMINI),
    in_project(".gemini/agents", Loads::Subagents, GEMINI),
    // GitHub Copilot CLI.
    in_home(".copilot/skills", Loads::Skills, COPILOT),
    in_home(".copilot/agents", Loads::Subagents, COPILOT),
    in_home(".copilot/installed-plugins", Loads::Plugins, COPILOT),
    in_project(".github/skills", Loads::Skills, COPILOT),
    in_project(".github/agents", Loads::Subagents, COPILOT),
    // OpenCode.
    in_home(".config/opencode/skills", Loads::Skills, OPENCODE),
    in_home(".config/opencode/commands", Loads::Commands, OPENCODE),
    in_home(".config/opencode/agents", Loads::Subagents, OPENCODE),
    in_home(".config/opencode/plugins", Loads::Plugins, OPENCODE),
    in_project(".opencode/skills", Loads::Skills, OPENCODE),
    in_project(".opencode/commands", Loads::Commands, OPENCODE),
    in_project(".opencode/agents", Loads::Subagents, OPENCODE),
    in_project(".opencode/plugins", Loads::Plugins, OPENCODE),
    // Kiro CLI, and Amazon Q Developer CLI, whose own in the home are its
    // login's (`~/.aws/amazonq`, R-011).
    in_home(".kiro/skills", Loads::Skills, KIRO),
    in_home(".kiro/prompts", Loads::Commands, KIRO),
    in_home(".kiro/agents", Loads::Subagents, KIRO),
    in_home(".kiro/powers", Loads::Plugins, KIRO),
    in_project(".kiro/skills", Loads::Skills, KIRO),
    in_project(".kiro/prompts", Loads::Commands, KIRO),
    in_project(".kiro/agents", Loads::Subagents, KIRO),
    in_project(".amazonq/prompts", Loads::Commands, KIRO),
    in_project(".amazonq/cli-agents", Loads::Subagents, KIRO),
    // Cline.
    in_home(".cline/skills", Loads::Skills, CLINE),
    in_home(".cline/workflows", Loads::Commands, CLINE),
    in_home(".cline/agents", Loads::Subagents, CLINE),
    in_home(".cline/plugins", Loads::Plugins, CLINE),
    in_project(".cline/skills", Loads::Skills, CLINE),
    in_project(".cline/workflows", Loads::Commands, CLINE),
    in_project(".cline/agents", Loads::Subagents, CLINE),
    in_project(".cline/plugins", Loads::Plugins, CLINE),
    // OpenClaw.
    in_home(".openclaw/skills", Loads::Skills, OPENCLAW),
];

/// Where an agent keeps settings: what lies in a folder, or a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kept {
    In,
    File,
}

/// Settings of an agent that is no signed one's, which its
/// own process may write.
#[derive(Clone, Copy, Debug)]
struct AgentSetting {
    /// Below a home folder and, unless `home`, below any folder.
    at: &'static str,
    home: bool,
    kept: Kept,
    what: &'static str,
    owner: Owner,
}

const fn setting(at: &'static str, kept: Kept, what: &'static str, owner: Owner) -> AgentSetting {
    AgentSetting { at, home: false, kept, what, owner }
}

const fn home_setting(at: &'static str, kept: Kept, what: &'static str, owner: Owner) -> AgentSetting {
    AgentSetting { home: true, ..setting(at, kept, what, owner) }
}

/// The settings and hooks each vendor documents.
const AGENT_SETTINGS: [AgentSetting; 8] = [
    setting(".kiro/settings", Kept::In, SETTINGS, KIRO),
    setting(".kiro/hooks", Kept::In, SETTINGS, KIRO),
    setting(".amazonq/mcp.json", Kept::File, SETTINGS, KIRO),
    setting(".cline/hooks", Kept::In, SETTINGS, CLINE),
    home_setting(".cline/cron", Kept::In, SETTINGS, CLINE),
    home_setting(".cline/data/settings/global-settings.json", Kept::File, SETTINGS, CLINE),
    home_setting(".openclaw/openclaw.json", Kept::File, SETTINGS, OPENCLAW),
    home_setting(".openclaw/hooks", Kept::In, SETTINGS, OPENCLAW),
];

impl AgentSetting {
    /// Whether `parts`, from where `at` would begin, is a file it covers, or
    /// with `folder` a folder at or in it.
    fn covers(&self, parts: &[&str], folder: bool) -> bool {
        let (n, more) = (depth(self.at), parts.len() > depth(self.at));
        begins(parts, self.at)
            && match self.kept {
                Kept::File => !folder && parts.len() == n,
                Kept::In => more || folder,
            }
    }

    fn planted(&self, folder: bool, global_one: bool) -> Planted {
        let what = if folder { SETTINGS_FOLDER } else { self.what };
        Planted { owner: Some(self.owner), ..if global_one { global(what) } else { local(what) } }
    }
}

/// The agent's setting that `rest`, a path below a home folder, is in that
/// home's own, or with `folder` a folder of them.
fn home_settings(rest: &[&str], folder: bool) -> Option<Planted> {
    AGENT_SETTINGS.iter().find(|s| s.covers(rest, folder)).map(|s| s.planted(folder, true))
}

/// The agent's setting that the components `all` are in a project's own, in
/// any folder but a home folder's agent folders ([`in_agent_folder`]).
fn project_settings(platform: Platform, all: &[&str], folder: bool) -> Option<Planted> {
    if in_agent_folder(platform, all) {
        return None;
    }
    AGENT_SETTINGS.iter().filter(|s| !s.home).find(|s| (0..all.len()).any(|i| s.covers(&all[i..], folder))).map(|s| s.planted(folder, false))
}

/// How many components `at` has.
fn depth(at: &str) -> usize {
    at.split('/').count()
}

/// Whether the components `parts` begin with those of `at`.
fn begins(parts: &[&str], at: &str) -> bool {
    at.split('/').enumerate().all(|(n, c)| parts.get(n) == Some(&c))
}

/// The home's agent place that `rest`, a path below a home folder, names
/// or lies in; with `file`, only what lies in it.
fn home_place(rest: &[&str], file: bool) -> Option<&'static AgentPlace> {
    AGENT_PLACES.iter().filter(|p| !p.project).find(|p| rest.len() >= depth(p.at) + usize::from(file) && begins(rest, p.at))
}

/// Whether `rest`, a path below a home folder, is a folder above a home's
/// agent place, such as `~/.copilot`.
fn above_home_place(rest: &[&str]) -> bool {
    !rest.is_empty()
        && AGENT_PLACES
            .iter()
            .filter(|p| !p.project)
            .any(|p| rest.len() < depth(p.at) && p.at.split('/').take(rest.len()).eq(rest.iter().copied()))
}

/// Whether the components `all` lie in a home folder's agent folder, one
/// that holds a home's agent place, such as `~/.codex`, where a project's
/// places are not looked for.
fn in_agent_folder(platform: Platform, all: &[&str]) -> bool {
    below_home(platform, all).is_some_and(|rest| {
        AGENT_PLACES
            .iter()
            .filter(|p| !p.project)
            .any(|p| p.at.rsplit_once('/').is_some_and(|(dir, _)| rest.len() > depth(dir) && begins(rest, dir)))
    })
}

/// The project's agent place that the components `all` name or lie in, in
/// any folder but a home folder's agent folders ([`in_agent_folder`]); with
/// `file`, only what lies in it.
fn project_place(platform: Platform, all: &[&str], file: bool) -> Option<&'static AgentPlace> {
    if in_agent_folder(platform, all) {
        return None;
    }
    AGENT_PLACES
        .iter()
        .filter(|p| p.project)
        .find(|p| (0..all.len()).any(|i| all.len() >= i + depth(p.at) + usize::from(file) && begins(&all[i..], p.at)))
}

/// Whether the components `all` end in a folder above a project's agent
/// place, such as `.opencode`, outside a home folder's agent folders.
fn above_project_place(platform: Platform, all: &[&str]) -> bool {
    !in_agent_folder(platform, all)
        && AGENT_PLACES
            .iter()
            .filter(|p| p.project)
            .any(|p| (1..depth(p.at)).any(|k| all.len() >= k && p.at.split('/').take(k).eq(all[all.len() - k..].iter().copied())))
}

/// A file in an agent place, or with `folder` a folder at or in one.
fn in_place(p: &AgentPlace, folder: bool) -> Planted {
    let what = if folder { p.loads.folder() } else { p.loads.what() };
    let base = if p.project { local(what) } else { global(what) };
    Planted { owner: Some(p.owner), loaded: true, ..base }
}

const PROFILES: [&str; 7] = [".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".profile"];

/// The shells' other start files in a home, on both platforms: bash's
/// `.bash_login`, which a login shell reads when there is no
/// `.bash_profile`, and `.bash_logout`, which it reads as it exits
/// (`bash(1)`, INVOCATION); zsh's `.zlogout`, which a login shell reads as
/// it exits, and the compiled form of each of zsh's start files, its name
/// with `.zwc` added, which zsh reads in place of the file when it is the
/// newer (`zsh(1)`, STARTUP/SHUTDOWN FILES; `zshbuiltins(1)`, `zcompile`).
const OTHER_PROFILES: [&str; 8] = [
    ".bash_login",
    ".bash_logout",
    ".zlogout",
    ".zshenv.zwc",
    ".zprofile.zwc",
    ".zshrc.zwc",
    ".zlogin.zwc",
    ".zlogout.zwc",
];

/// The folders in a home folder that hold the IDEs' extensions, in
/// `extensions` inside each: VS Code's, Cursor's, VS Code Insiders',
/// Windsurf's and VSCodium's. An editor's server on a remote machine is not
/// one: it installs its extensions itself, from a login that may be a session.
const IDE_HOMES: [&str; 5] = [".vscode", ".cursor", ".vscode-insiders", ".windsurf", ".vscode-oss"];

/// What lies below the folder a JetBrains editor loads its plugins from, `rest`
/// being the path below the home: `plugins` in the editor's own folder on
/// macOS, and that folder itself on Linux. The editor's folder ends in its
/// version, which its Toolbox's and the record of consent beside it do not.
fn jetbrains_plugins<'a, 'b>(platform: Platform, rest: &'a [&'b str]) -> Option<&'a [&'b str]> {
    let (editor, below) = match (platform, rest) {
        (Platform::MacOs, ["library", "application support", "jetbrains", editor, "plugins", below @ ..]) => (editor, below),
        (Platform::Linux, [".local", "share", "jetbrains", editor, below @ ..]) => (editor, below),
        _ => return None,
    };
    versioned(editor).then_some(below)
}

fn versioned(editor: &str) -> bool {
    editor.ends_with(|c: char| c.is_ascii_digit())
}

/// The Login Items store's folder under `~/Library/Application Support`.
/// It was not there on a macOS 26.5 host.
const LOGIN_ITEMS_HOME: &str = "com.apple.backgroundtaskmanagementagent";

/// The system's Login Items store's folder under `/private/var/db`, which
/// root alone may write. It is there on a macOS 26.5 host, closed even to
/// listing, and on macOS 27.2, holding `BackgroundItems-v18.btm` and its
/// siblings.
const LOGIN_ITEMS_SYSTEM: &str = "com.apple.backgroundtaskmanagement";

/// The folders in a home folder whose `bin` is commonly on the PATH, with
/// `~/bin` itself: pipx's, Cargo's, Go's, Bun's, Deno's, npm's own and
/// OpenCode's, whose own update writes there in its session.
const HOME_TOOLS: [&str; 7] = [".local", ".cargo", "go", ".bun", ".deno", ".npm-global", ".opencode"];

/// The folders package managers install programs' code in, which the links
/// in the folders on the PATH lead to: Homebrew's Cellar and global npm
/// packages, in both Homebrew prefixes.
const INSTALLED_ROOTS: [&[&str]; 4] = [
    &["opt", "homebrew", "cellar"],
    &["opt", "homebrew", "lib", "node_modules"],
    &["usr", "local", "cellar"],
    &["usr", "local", "lib", "node_modules"],
];

/// The same on Linux: npm's global packages under `/usr/local`, where Claude
/// Code, Codex and Gemini CLI lie when npm installs them for every account.
const LINUX_INSTALLED_ROOTS: [&[&str]; 1] = [&["usr", "local", "lib", "node_modules"]];

/// The same in a home folder: npm's own global packages, pipx's venvs in
/// its older and newer places, and Cargo's unpacked crate sources, which
/// run at a crate's next build.
const HOME_INSTALLED_ROOTS: [&[&str]; 4] = [
    &[".npm-global", "lib", "node_modules"],
    &[".local", "pipx", "venvs"],
    &[".local", "share", "pipx", "venvs"],
    &[".cargo", "registry", "src"],
];

/// The installed-code folder ([`INSTALLED_ROOTS`] or
/// [`LINUX_INSTALLED_ROOTS`], [`HOME_INSTALLED_ROOTS`]) that the components
/// `all` name or lie in, as its kind of code and how many components name
/// it.
fn installed_root(platform: Platform, all: &[&str]) -> Option<(&'static str, usize)> {
    let (roots, rest, base): (&[&[&str]], &[&str], usize) = match below_home(platform, all) {
        Some(rest) => (&HOME_INSTALLED_ROOTS, rest, all.len() - rest.len()),
        None if platform == Platform::MacOs => (&INSTALLED_ROOTS, all, 0),
        None => (&LINUX_INSTALLED_ROOTS, all, 0),
    };
    let root = roots.iter().find(|r| rest.starts_with(r))?;
    Some((if root[0] == ".cargo" { CRATE_SOURCE } else { INSTALLED }, base + root.len()))
}

/// The folders a macOS program's usual search finds a library or a framework
/// in, which `all` is or lies in, with what is below it: dyld's own fallbacks
/// that are not sealed (`dyld(1)`), a home's frameworks, and Homebrew's, by
/// whose links in `opt` its programs name each other's libraries.
fn library_place<'a, 'b>(all: &'a [&'b str]) -> Option<(Libraries, &'a [&'b str])> {
    let rest = below_home(Platform::MacOs, all).unwrap_or(all);
    match rest {
        ["library", "frameworks", below @ ..] => Some((Libraries::Frameworks, below)),
        ["opt", "homebrew", "frameworks", below @ ..] | ["usr", "local", "frameworks", below @ ..] if rest.len() == all.len() => Some((Libraries::Frameworks, below)),
        ["opt", "homebrew", "lib", below @ ..] | ["usr", "local", "lib", below @ ..] if rest.len() == all.len() => Some((Libraries::Plain, below)),
        ["opt", "homebrew", "opt", below @ ..] | ["usr", "local", "opt", below @ ..] if rest.len() == all.len() => Some((Libraries::Links, below)),
        _ => None,
    }
}

/// How a folder of [`library_place`]'s keeps its libraries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Libraries {
    Plain,
    Frameworks,
    /// A link to each package's own folder.
    Links,
}

/// Whether a name is a library's: one that ends as libraries do, with or
/// without a version after it.
fn library_name(name: &str) -> bool {
    let versioned = name.rsplit_once(".so.").is_some_and(|(_, v)| v.starts_with(|c: char| c.is_ascii_digit()) && v.chars().all(|c| c.is_ascii_digit() || c == '.'));
    versioned || [".dylib", ".so", ".tbd"].iter().any(|end| name.ends_with(end))
}

/// Whether the components `all` name a library where a program's usual search
/// finds one ([`library_place`]): by its name, or as a framework's own program
/// or the link to its current version. A package of Python's or npm's is its
/// package manager's.
fn library(all: &[&str]) -> bool {
    let Some((kind, below)) = library_place(all) else { return false };
    if below.iter().any(|c| matches!(*c, "site-packages" | "dist-packages" | "node_modules")) {
        return false;
    }
    let named = below.last().is_some_and(|n| library_name(n));
    match kind {
        Libraries::Plain => named,
        Libraries::Links => below.len() == 1,
        Libraries::Frameworks => {
            named
                || match below {
                    [bundle] | [bundle, "versions", "current"] => bundle.ends_with(".framework"),
                    [bundle, name] | [bundle, "versions", _, name] => bundle.strip_suffix(".framework") == Some(*name),
                    _ => false,
                }
        }
    }
}

/// Whether the components `all` name a folder of [`library_place`]'s, or one of
/// a framework's down to its versions.
fn library_folder(all: &[&str]) -> bool {
    match library_place(all) {
        Some((_, [])) => true,
        Some((Libraries::Frameworks, [bundle] | [bundle, "versions"] | [bundle, "versions", _])) => bundle.ends_with(".framework"),
        _ => false,
    }
}

/// The folder a write of a library at `all` is told once by
/// ([`told_once_by`]): Homebrew's folder of programs for its own, so that one
/// install of a package is told as one, and else the folder it is found in.
fn library_told_by(all: &[&str]) -> Option<String> {
    let below = library_place(all)?.1;
    let top = &all[..all.len() - below.len()];
    Some(match top {
        ["opt", "homebrew", _] => "/opt/homebrew/cellar".to_owned(),
        ["usr", "local", "opt" | "frameworks"] => "/usr/local/cellar".to_owned(),
        _ => format!("/{}", top.join("/")),
    })
}

/// Whether the components `all` name a file Python runs at its start,
/// directly in a `site-packages` or `dist-packages` folder: a `.pth` file,
/// whose `import` lines run at every start, `sitecustomize.py` or
/// `usercustomize.py`.
fn python_start(all: &[&str]) -> bool {
    matches!(all, [.., "site-packages" | "dist-packages", name]
        if name.ends_with(".pth") || matches!(*name, "sitecustomize.py" | "usercustomize.py"))
}

/// The folder by which writes of installed code at `all` are told once
/// ([`told_once_by`]), as a count of its components: the installed-code
/// folder they lie in, or the `site-packages` folder of Python's start-up
/// code. None for a folder above them, which stands for itself.
fn installed_top(platform: Platform, all: &[&str]) -> Option<usize> {
    match installed_root(platform, all) {
        Some((_, n)) => Some(n),
        None if python_start(all) => Some(all.len() - 1),
        None if matches!(all, [.., "site-packages" | "dist-packages"]) => Some(all.len()),
        None => None,
    }
}

/// A file of installed code at `all`, by [`installed_root`] or
/// [`python_start`].
fn installed_file(platform: Platform, all: &[&str]) -> Option<Planted> {
    match installed_root(platform, all) {
        Some((what, n)) if all.len() > n => Some(installed(what)),
        _ => python_start(all).then_some(installed(PYTHON_START)),
    }
}

/// A folder of installed code at `all`, or one above a place of it.
fn installed_folder(platform: Platform, all: &[&str]) -> Option<Planted> {
    let above = match (below_home(platform, all), all) {
        (_, ["opt", "homebrew", "lib"]) if platform == Platform::MacOs => Some(INSTALLED_FOLDER),
        (_, ["usr", "local", "lib"]) => Some(INSTALLED_FOLDER),
        (Some(rest), _) => match rest {
            [".npm-global", "lib"] | [".local", "pipx" | "share"] | [".local", "share", "pipx"] => Some(INSTALLED_FOLDER),
            [".cargo", "registry"] => Some(CRATE_SOURCE_FOLDER),
            _ => None,
        },
        _ => None,
    };
    if let Some(what) = above {
        return Some(installed(what));
    }
    match installed_root(platform, all) {
        Some((CRATE_SOURCE, _)) => Some(installed(CRATE_SOURCE_FOLDER)),
        Some(_) => Some(installed(INSTALLED_FOLDER)),
        None => matches!(all, [.., "site-packages" | "dist-packages"]).then_some(installed(PYTHON_START_FOLDER)),
    }
}

/// Whether `path`, as Endpoint Security reports it, is a file that runs
/// code later. Case is folded and `.` and `..` resolved, as for protected
/// files. The places are the host's ([`planted_on`]).
pub fn planted(path: &str) -> Option<Planted> {
    planted_on(RULES, path)
}

/// [`planted`] with the places of `platform`.
pub fn planted_on(platform: Platform, path: &str) -> Option<Planted> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    if platform == Platform::Linux
        && let Some(p) = linux_agent_install(&all)
    {
        return Some(p);
    }
    let fixed = match below_home(platform, &all) {
        Some(rest) => home_planted(platform, rest),
        None => system_planted(platform, &all),
    };
    fixed.or_else(|| project_relative(platform, &all)).or_else(|| installed_file(platform, &all)).or_else(|| starts::file(platform, &all)).or_else(|| steering::file(platform, &all))
}

/// A file that runs code later at a fixed place outside the homes.
fn system_planted(platform: Platform, all: &[&str]) -> Option<Planted> {
    if platform == Platform::Linux {
        return linux_system_planted(all);
    }
    // PAM's settings, which choose the modules a login or `sudo` loads, in
    // the order pam.conf(5) reads them, `sudo_local` among them (macOS 26's
    // `/etc/pam.d/sudo` includes it).
    if let Some(etc) = crate::below_etc(platform, all) {
        return match etc {
            ["pam.d", _] | ["pam.conf"] => Some(late_session(global(PAM))),
            // What the start of older systems ran, and what `emond` ran by its
            // rules: macOS 26 has the first two files and neither program.
            ["rc.common" | "rc.netboot" | "rc.local" | "rc.boot" | "rc"] | ["emond.d", _, ..] => Some(late_session(global(SYSTEM_START))),
            _ => None,
        };
    }
    match all {
        ["library", "launchagents" | "launchdaemons", _, ..] => Some(global(STARTUP)),
        ["library", "startupitems", _, ..] => Some(late_session(global(SYSTEM_START))),
        ["usr", "local", "etc", "pam.d", _] | ["usr", "local", "etc", "pam.conf"] => Some(late_session(global(PAM))),
        // The modules Homebrew installs, which such a setting names by their
        // links or where they are kept.
        ["usr", "local", "lib", "pam", _]
        | ["opt", "homebrew", "lib", "pam", _]
        | ["usr", "local", "cellar", _, _, "lib", "pam", _]
        | ["opt", "homebrew", "cellar", _, _, "lib", "pam", _] => Some(late_session(global(PAM))),
        // Authorisation plug-ins, which the login window and others load,
        // and the database whose rules turn one on (Apple's TN2228).
        ["library", "security", "securityagentplugins", _, ..] | ["private", "var", "db", "auth.db"] | ["var", "db", "auth.db"] => {
            Some(late_session(global(AUTHORISATION)))
        }
        // Kernel and system extensions, and those staged for loading
        // (kmutil(8); the role of `SystemExtensions` unverified).
        ["library", "extensions" | "stagedextensions" | "systemextensions", _, ..] => Some(late_session(global(KERNEL_EXTENSION))),
        // Every account's: Chrome's external extensions, Chrome's and
        // Chromium's native messaging hosts, and Firefox's manifests and
        // extensions (Chrome's pages and MDN's, as in a home).
        ["library", "application support", "google", "chrome", "external extensions", _]
        | ["library", "application support", "mozilla", "extensions", _, ..] => Some(late_session(global(BROWSER_EXTENSION))),
        ["library", "google", "chrome", "nativemessaginghosts", _] | ["library", "application support", "chromium", "nativemessaginghosts", _] => {
            Some(late_session(global(MESSAGING_HOST)))
        }
        ["library", "application support", "mozilla", m, _] if MACOS_MOZILLA_MANIFESTS.contains(m) => Some(late_session(global(MESSAGING_HOST))),
        // The preferences a configuration profile manages, which apply over
        // a program's own, browsers' policies among them (unverified).
        ["library", "managed preferences", _, ..] => Some(late_session(global(MANAGED_PREFERENCES))),
        // Root's to write, so a root process in a session could: the
        // system's Login Items store, cron's tables and at's jobs, by
        // `/private/var` or `/var`, and by `/usr/lib/cron`, a link to
        // `/private/var/at`.
        ["private", "var", "db", LOGIN_ITEMS_SYSTEM, _, ..] | ["var", "db", LOGIN_ITEMS_SYSTEM, _, ..] => Some(global(LOGIN_ITEMS)),
        ["private", "var", "at", "tabs" | "jobs", _, ..]
        | ["var", "at", "tabs" | "jobs", _, ..]
        | ["usr", "lib", "cron", "tabs" | "jobs", _, ..] => Some(global(SCHEDULED)),
        // Settings Homebrew's git, ssh, npm and OpenSSL read for every run,
        // each of which can name a program or a library to load. `brew`
        // writes some as it installs, so they are told of as installed code.
        ["opt", "homebrew", "etc", name] | ["usr", "local", "etc", name] if ["gitconfig", "npmrc"].contains(name) => {
            Some(late_session(installed(if *name == "npmrc" { TOOL } else { GIT_CONFIG })))
        }
        // A VPN's settings, which can name a program to run as it connects.
        ["opt", "homebrew", "etc", "wireguard" | "openvpn", _, ..] | ["usr", "local", "etc", "wireguard" | "openvpn", _, ..] => Some(late_session(installed(TOOL))),
        ["opt", "homebrew", "etc", "ssh", "ssh_config"] | ["usr", "local", "etc", "ssh", "ssh_config"] => Some(late_session(installed(SSH_SYSTEM))),
        ["opt", "homebrew", "etc", ssl, "openssl.cnf"] | ["usr", "local", "etc", ssl, "openssl.cnf"] if ssl.starts_with("openssl") => {
            Some(late_session(installed(TOOL)))
        }
        _ if library(all) => Some(late_session(installed(LIBRARY))),
        // A program directly in a folder on the PATH.
        ["opt", "homebrew", "bin" | "sbin", _] | ["usr", "local", "bin" | "sbin", _] => Some(program(PROGRAM)),
        _ => None,
    }
}

/// A file that runs code later at a fixed place outside the homes on Linux:
/// a program directly in `/usr/local/bin`, where npm linked the agents'
/// programs, or `/usr/local/sbin`; the system's and the users' systemd units in
/// the folders root keeps, by `systemd.unit(5)`'s load paths, with their
/// `.wants` links and drop-ins; the environment systemd's user instance gives
/// its services (`environment.d(5)`) and the one `pam_env` reads
/// (`pam_env(8)`); the desktop's autostart entries (the XDG Autostart
/// specification); the system's shell start files (`bash(1)`, `zsh(1)` and
/// fish's manual); cron's and at's spools and tables (`cron(8)`, `crontab(5)`,
/// `at(1)`, `atd(8)`); git's system configuration; and the agents' system
/// settings, each from its vendor's page. Every one is root's to write, so only
/// a root process in a session could, as for macOS's `/Library/LaunchDaemons`.
fn linux_system_planted(all: &[&str]) -> Option<Planted> {
    match all {
        ["usr", "local", "bin" | "sbin", _] => Some(program(PROGRAM)),
        ["etc", "systemd", "system" | "system.control" | "user", _, ..]
        | ["etc", "xdg", "systemd", "user", _, ..]
        | ["usr", "local", "lib", "systemd", "system" | "user", _, ..] => Some(global(SYSTEMD_UNIT)),
        ["etc", "environment"] | ["etc", "environment.d", _] => Some(global(ENVIRONMENT)),
        ["etc", "xdg", "autostart", _] => Some(global(AUTOSTART)),
        ["etc", "profile" | "bash.bashrc" | "bash.bash_logout"] | ["etc", "profile.d", _] => Some(global(PROFILE)),
        ["etc", "zsh", "zshenv" | "zprofile" | "zshrc" | "zlogin" | "zlogout"] => Some(global(PROFILE)),
        ["etc", "fish", "config.fish"] | ["etc", "fish", "conf.d" | "functions", _, ..] => Some(global(PROFILE)),
        ["var", "spool", "cron", "crontabs" | "atjobs", _]
        | ["etc", "crontab"]
        | ["etc", "cron.d" | "cron.hourly" | "cron.daily" | "cron.weekly" | "cron.monthly", _] => Some(global(SCHEDULED)),
        ["etc", "gitconfig"] => Some(global(GIT_CONFIG)),
        ["etc", "claude-code", _, ..] | ["etc", "codex", "config.toml" | "requirements.toml"] | ["etc", "gemini-cli", "settings.json"] | ["etc", "opencode", _, ..] => {
            Some(global(SETTINGS))
        }
        // Each read by what it names (unverified from a manual here): the
        // loader's preloads and library folders, apt's hooks, the login
        // message's scripts, udev's rules, systemd's generators and managers'
        // settings, module options, PAM, sudo, the X session's scripts,
        // NetworkManager's dispatcher, rc.local and bash's completions.
        ["etc", "ld.so.preload" | "rc.local"]
        | ["etc", "ld.so.conf.d" | "update-motd.d" | "modprobe.d" | "pam.d" | "sudoers.d" | "bash_completion.d", _]
        | ["etc", "apt", "apt.conf.d", _]
        | ["etc", "udev", "rules.d", _]
        | ["etc", "security", _, ..]
        | ["etc", "x11", "xsession.d", _]
        | ["etc", "networkmanager", "dispatcher.d", _, ..] => Some(global(SYSTEM_START)),
        ["etc", "systemd", "system-generators" | "user-generators" | "system.conf.d" | "user.conf.d", _]
        | ["etc", "systemd", "system.conf" | "user.conf"] => Some(global(SYSTEMD_UNIT)),
        // The loader's list of library folders and its cache of them
        // (ld.so(8)), and dpkg's maintainer scripts in `/var/lib/dpkg/info`,
        // are no places for now: `ldconfig` and dpkg write each by a
        // temporary file renamed onto it, which a root session's run would
        // have held. They return once a tool's own
        // rename of its temporary file is told from a planting.
        // SysV's scripts and the links of each run level that start them,
        // which systemd before 260 makes into units
        // (systemd-sysv-generator(8)), and Upstart's jobs.
        ["etc", "init.d" | "rc0.d" | "rc1.d" | "rc2.d" | "rc3.d" | "rc4.d" | "rc5.d" | "rc6.d" | "rcs.d", _] => Some(late_session(global(SYSTEM_START))),
        // The same on the Red Hat family, where those are links into
        // `/etc/rc.d`, whose real paths the kernel gives.
        ["etc", "rc.d", "init.d" | "rc0.d" | "rc1.d" | "rc2.d" | "rc3.d" | "rc4.d" | "rc5.d" | "rc6.d", _] | ["etc", "rc.d", "rc.local"] => {
            Some(late_session(global(SYSTEM_START)))
        }
        ["etc", "init", job] if job.ends_with(".conf") => Some(late_session(global(SYSTEM_START))),
        // The kernel modules loaded at boot, a list of names
        // (modules-load.d(5), modules(5)).
        ["etc", "modules"]
        | ["etc", "modules-load.d", _]
        | ["usr", "lib", "modules-load.d", _]
        | ["usr", "local", "lib", "modules-load.d", _] => Some(late_session(global(MODULES_LOADED))),
        // The kernel's lists of its modules, `modules.dep` and the others
        // beside it, which depmod makes and modprobe reads (depmod(8)),
        // by their exact names, so that no module is taken for one.
        ["lib", "modules", _, list] | ["usr", "lib", "modules", _, list] if MODULE_LISTS.contains(list) => Some(late_session(global(MODULE_LIST))),
        // Kernel modules, and what builds them or the boot image, each
        // known by its place alone where its tree is large, never walked
        // (depmod(8), dkms(8), initramfs-tools(7), dracut.conf(5); dracut's
        // modules.d and depmod.d unverified).
        ["lib", "modules", ..]
        | ["usr", "lib", "modules", ..]
        | ["var", "lib", "dkms", ..]
        | ["etc", "initramfs-tools", ..]
        | ["usr", "share", "initramfs-tools", "hooks" | "scripts", ..]
        | ["usr", "lib", "dracut", "modules.d", ..] => Some(late_session(global(BOOT))),
        ["usr", "src", _, "dkms.conf"]
        | ["etc", "dkms", "framework.conf"]
        | ["etc", "dkms", "framework.conf.d", _]
        | ["etc", "dracut.conf"]
        | ["etc", "dracut.conf.d", _]
        | ["usr", "lib", "dracut", "dracut.conf.d", _]
        | ["etc", "depmod.d", _] => Some(late_session(global(BOOT))),
        // What the machine starts from: the kernel, its boot image, the boot
        // loader, and the EFI partition below them.
        ["boot", _, ..] => Some(late_session(global(BOOT))),
        // The package managers': the sources apt installs from and the keys
        // it trusts (sources.list(5)), and DNF's repositories (its
        // configuration reference), which are read as data.
        ["etc", "apt", "sources.list" | "trusted.gpg"]
        | ["etc", "apt", "sources.list.d" | "trusted.gpg.d" | "keyrings", _]
        | ["usr", "share", "keyrings", _]
        | ["etc", "yum.repos.d", _] => Some(late_session(global(PACKAGE_SOURCES))),
        // Their settings and hooks: dpkg's settings (dpkg.cfg(5)), DNF's
        // plugins (the plugins' folder unverified) and pacman's hooks
        // (alpm-hooks(5)).
        ["etc", "dpkg", "dpkg.cfg"]
        | ["etc", "dpkg", "dpkg.cfg.d", _]
        | ["etc", "dnf", "plugins", _]
        | ["etc", "pacman.d", "hooks", _]
        | ["usr", "share", "libalpm", "hooks", _] => Some(late_session(global(PACKAGE))),
        // The browsers' policies, Chrome's and Chromium's in their own
        // folders (Chrome Enterprise's help and Chromium's Linux quick
        // start), Edge's and Brave's by the same form (unverified); the
        // extensions Chrome installs in every profile, on Linux without
        // asking (Chrome's "Install extensions" page); and the system's
        // native messaging hosts (Chrome's native messaging page).
        ["etc", "opt", "chrome" | "edge", "policies", _, ..] | ["etc", "chromium" | "chromium-browser" | "brave", "policies", _, ..] => {
            Some(late_session(global(BROWSER_POLICY)))
        }
        ["opt", "google", "chrome", "extensions", _] | ["usr", "share", "google-chrome", "extensions", _] => Some(late_session(global(BROWSER_EXTENSION))),
        ["etc", "opt", "chrome", "native-messaging-hosts", _] | ["etc", "chromium", "native-messaging-hosts", _] => Some(late_session(global(MESSAGING_HOST))),
        // The administrator's settings, which a root session could change to
        // take the machine: who may run what as root (sudoers(5)), how sshd
        // and ssh behave and the script sshd runs at a login (sshd(8)), the
        // certificates the machine trusts, only the folders an administrator
        // adds to (the system's own bundle and `/etc/ssl/certs` are written
        // by packages and the update tools and left out), what suspends the
        // machine (logind.conf(5), systemd-sleep.conf(5)), the audit, SELinux,
        // AppArmor, sysctl, rsyslog and fail2ban settings that watch it or
        // harden it, its firewalls, and where its mail goes. Each is
        // `late_session`: refused late unless its requester is shown to be
        // outside every session. From a manual that was opened: sudoers(5), sshd(8)'s
        // `sshd_config` and `sshrc`, logind.conf(5), systemd-sleep.conf(5),
        // auditd(8)'s folder and files, sysctl.d(5), ufw's and firewalld's
        // folders and the fail2ban `jail.local` and `jail.d`. Unverified, from
        // no page that was opened: the trust store folders, SELinux's and
        // AppArmor's, `sysctl.conf`, rsyslog's, nftables', iptables-persistent's and
        // Red Hat's `sysconfig/iptables`, `ssh_config.d`, `sshd_config.d`,
        // the mail transports' files and the web servers' folders.
        ["etc", "sudoers"] => Some(late_session(global(SUDO_SETTINGS))),
        ["etc", "ssh", "sshd_config" | "ssh_config" | "sshrc"] | ["etc", "ssh", "sshd_config.d" | "ssh_config.d", _] => Some(late_session(global(SSH_SYSTEM))),
        ["usr", "local", "share", "ca-certificates", _] | ["etc", "pki", "ca-trust", "source", "anchors", _] => Some(late_session(global(TRUST_SOURCE))),
        ["etc", "systemd", "logind.conf" | "sleep.conf"] | ["etc", "systemd", "logind.conf.d" | "sleep.conf.d", _] => Some(late_session(global(POWER_SETTINGS))),
        ["etc", "audit", "auditd.conf" | "audit.rules"]
        | ["etc", "audit", "rules.d", _]
        | ["etc", "selinux", "config"]
        | ["etc", "apparmor.d", "disable" | "force-complain", _]
        | ["etc", "sysctl.conf"]
        | ["etc", "sysctl.d", _]
        | ["etc", "rsyslog.conf"]
        | ["etc", "rsyslog.d", _]
        | ["etc", "fail2ban", "jail.local"]
        | ["etc", "fail2ban", "jail.d", _] => Some(late_session(global(SECURITY_TOOL))),
        ["etc", "ufw", _] | ["etc", "nftables.conf"] | ["etc", "iptables", _] | ["etc", "firewalld", _, ..] | ["etc", "sysconfig", "iptables"] => {
            Some(late_session(global(FIREWALL)))
        }
        ["etc", "aliases"] | ["etc", "postfix", "main.cf" | "master.cf"] | ["etc", "exim4", "conf.d", _, ..] => Some(late_session(global(MAIL_TRANSPORT))),
        // Each of Postfix's tables, and what `postmap` makes of it beside it,
        // which is the one Postfix reads.
        ["etc", "postfix", name] if POSTFIX_TABLES.contains(&["db", "lmdb", "cdb", "dir", "pag"].iter().find_map(|end| name.strip_suffix(end)?.strip_suffix('.')).unwrap_or(name)) => {
            Some(late_session(global(MAIL_TRANSPORT)))
        }
        ["etc", "exim4", name] if name.starts_with("exim4.conf") => Some(late_session(global(MAIL_TRANSPORT))),
        // A web server's code: a file with a code extension below the folders
        // the common servers serve from. A webroot inside a project is
        // ordinary code and is not here. Told to an agent, refused to a
        // script, as installed code is.
        ["var", "www", .., name] | ["srv", "www" | "http", .., name] | ["usr", "lib", "cgi-bin", .., name] if web_code(name) => Some(late_session(installed(WEB_CODE))),
        _ => None,
    }
}

/// The extensions of files a web server runs: PHP's, Java server pages, CGI
/// and Perl scripts and Active Server Pages.
const WEB_CODE_EXTENSIONS: [&str; 9] = [".php", ".phtml", ".phar", ".jsp", ".jspx", ".cgi", ".pl", ".asp", ".aspx"];

/// Whether `name`, lower-cased, is a file a web server runs.
fn web_code(name: &str) -> bool {
    WEB_CODE_EXTENSIONS.iter().any(|e| name.ends_with(e))
}

/// The folders that hold [`linux_system_planted`]'s files, or are above one. A large tree, such as `/usr/share`,
/// is named alone, so the start's walk lists it but goes no further.
fn linux_system_holds(all: &[&str]) -> Option<Planted> {
    match all {
        ["etc", "ld.so.conf.d" | "update-motd.d" | "modprobe.d" | "pam.d" | "sudoers.d" | "bash_completion.d" | "security", ..]
        | ["etc", "apt" | "udev" | "x11" | "networkmanager", ..] => Some(global(SYSTEM_START_FOLDER)),
        ["etc", "init.d" | "rc0.d" | "rc1.d" | "rc2.d" | "rc3.d" | "rc4.d" | "rc5.d" | "rc6.d" | "rcs.d" | "init"] => Some(late_session(global(SYSTEM_START_FOLDER))),
        ["etc", "rc.d"] | ["etc", "rc.d", "init.d" | "rc0.d" | "rc1.d" | "rc2.d" | "rc3.d" | "rc4.d" | "rc5.d" | "rc6.d"] => {
            Some(late_session(global(SYSTEM_START_FOLDER)))
        }
        ["etc", "modules-load.d"] | ["usr", "lib", "modules-load.d"] | ["usr", "local", "lib", "modules-load.d"] => {
            Some(late_session(global(SYSTEM_START_FOLDER)))
        }
        ["usr", "src", _]
        | ["etc", "dkms"]
        | ["etc", "dkms", "framework.conf.d"]
        | ["usr", "share", "initramfs-tools"]
        | ["etc", "dracut.conf.d"]
        | ["usr", "lib", "dracut"]
        | ["usr", "lib", "dracut", "dracut.conf.d"]
        | ["etc", "depmod.d"]
        | ["boot", ..] => Some(late_session(global(BOOT_FOLDER))),
        ["etc", "dpkg"]
        | ["etc", "dpkg", "dpkg.cfg.d"]
        | ["usr", "share", "keyrings"]
        | ["etc", "yum.repos.d"]
        | ["etc", "dnf"]
        | ["etc", "dnf", "plugins"]
        | ["etc", "pacman.d"]
        | ["etc", "pacman.d", "hooks"]
        | ["usr", "share", "libalpm"]
        | ["usr", "share", "libalpm", "hooks"] => Some(late_session(global(PACKAGE_FOLDER))),
        ["opt"] | ["usr", "share"] | ["usr", "lib"] | ["usr", "src"] | ["var", "lib"] | ["etc", "opt"] => Some(late_session(global(ABOVE))),
        ["opt", "google"]
        | ["opt", "google", "chrome"]
        | ["opt", "google", "chrome", "extensions"]
        | ["usr", "share", "google-chrome"]
        | ["usr", "share", "google-chrome", "extensions"]
        | ["etc", "opt", "chrome" | "edge"]
        | ["etc", "chromium" | "chromium-browser" | "brave"]
        | ["etc", "opt", "chrome" | "edge", "policies", ..]
        | ["etc", "chromium" | "chromium-browser" | "brave", "policies", ..]
        | ["etc", "opt", "chrome", "native-messaging-hosts"]
        | ["etc", "chromium", "native-messaging-hosts"] => Some(late_session(global(BROWSER_FOLDER))),
        // The folders of the administrator's settings and their ways down. A
        // webroot is named by its top alone, and a folder below it is judged
        // as a folder put there; its files are places by their names.
        ["etc", "ssh"]
        | ["etc", "ssh", "sshd_config.d" | "ssh_config.d"]
        | ["usr", "local", "share"]
        | ["usr", "local", "share", "ca-certificates"]
        | ["etc", "pki"]
        | ["etc", "pki", "ca-trust"]
        | ["etc", "pki", "ca-trust", "source"]
        | ["etc", "pki", "ca-trust", "source", "anchors"]
        | ["etc", "systemd", "logind.conf.d" | "sleep.conf.d"]
        | ["etc", "audit"]
        | ["etc", "audit", "rules.d"]
        | ["etc", "selinux"]
        | ["etc", "apparmor.d"]
        | ["etc", "apparmor.d", "disable" | "force-complain"]
        | ["etc", "sysctl.d"]
        | ["etc", "rsyslog.d"]
        | ["etc", "fail2ban"]
        | ["etc", "fail2ban", "jail.d"]
        | ["etc", "ufw"]
        | ["etc", "iptables"]
        | ["etc", "firewalld", ..]
        | ["etc", "sysconfig"]
        | ["etc", "postfix"]
        | ["etc", "exim4"]
        | ["etc", "exim4", "conf.d"] => Some(late_session(global(SYSTEM_SETTINGS_FOLDER))),
        ["srv"] => Some(late_session(global(ABOVE))),
        ["var", "www"] | ["srv", "www" | "http"] | ["usr", "lib", "cgi-bin"] => Some(late_session(installed(WEB_FOLDER))),
        _ => None,
    }
}

/// A file that runs code later at a fixed place in a Linux home folder that
/// macOS has no use for, `rest` being the path below the home: the user's
/// systemd units, by `systemd.unit(5)`'s user load paths in a home; the
/// environment the user's systemd instance gives its services
/// (`environment.d(5)`) and `pam_env`'s user file (`pam_env(8)`, read where
/// a PAM service sets `user_readenv=1`, as Ubuntu's `sshd` does); the
/// desktop's autostart entries; fish's vendor folders in the user's data
/// folder; and the X session's files (`Xsession(5)`). bash's and zsh's
/// other start files are both platforms' ([`OTHER_PROFILES`]).
fn linux_home_planted(rest: &[&str]) -> Option<Planted> {
    match rest {
        [".config", "systemd", "user" | "user.control", _, ..] | [".local", "share", "systemd", "user", _, ..] => Some(global(SYSTEMD_UNIT)),
        [".config", "environment.d", _] | [".pam_environment"] => Some(global(ENVIRONMENT)),
        [".config", "autostart", _] => Some(global(AUTOSTART)),
        [".xsessionrc" | ".xsession"] => Some(global(PROFILE)),
        [".local", "share", "fish", "vendor_conf.d" | "vendor_functions.d", _, ..] => Some(global(PROFILE)),
        // Claude Code's native builds, each a session root by its path
        // (`crates/linux-client/src/config.rs`, `DEFAULT_ROOTS`), whose own
        // process owns its login on Linux: Claude Code's own alone, as its
        // settings are.
        [".local", "share", "claude", "versions", _, ..] => Some(Planted { owner: Some(CLAUDE), ..global(CLAUDE_BUILD) }),
        // Each read by what it names (unverified from a manual here): the user
        // manager's own settings, bash's completions, desktop entries,
        // file-type handlers and session bus services, the X session's start
        // files, KDE's start scripts, the dconf database, oh-my-zsh's custom
        // folder and Nautilus's scripts.
        [".config", "systemd", "user.conf"] | [".config", "systemd", "user.conf.d", _] => Some(global(SYSTEMD_UNIT)),
        [".bash_completion" | ".xprofile" | ".xinitrc"] | [".local", "share", "bash-completion", "completions", _] => Some(global(PROFILE)),
        [".oh-my-zsh", "custom", _, ..] => Some(global(PROFILE)),
        [".local", "share", "applications" | "nautilus", _, ..] | [".config", "mimeapps.list"] | [".local", "share", "dbus-1", "services", _] => {
            Some(global(DESKTOP))
        }
        [".config", "plasma-workspace", "env", _] | [".config", "autostart-scripts", _] => Some(global(AUTOSTART)),
        [".config", "dconf", "user"] => Some(global(SETTINGS)),
        // The user's mailcap, which mail readers
        // read before the system's to choose the program a file's type
        // runs [mailcap(5)]; and the browsers' manifests and handler
        // choices in the home ([`browser_place`]).
        [".mailcap"] => Some(global(MAILCAP)),
        _ => browser_place(rest).and_then(|(file, what)| file.then(|| browser_planted(what))),
    }
}

/// Firefox's three folders of manifests in `~/.mozilla`, each naming a
/// program or a library the browser runs or loads later (MDN, "Native
/// manifests"): native messaging hosts, managed storage and PKCS #11
/// modules. Thunderbird reads them there too (Gecko's
/// `XRE_USER_NATIVE_MANIFESTS`, `$HOME/.mozilla` on Linux).
const MOZILLA_MANIFESTS: [&str; 3] = ["native-messaging-hosts", "managed-storage", "pkcs11-modules"];

/// A Firefox or Thunderbird profile's files that choose a program or a
/// library: the program each file type or protocol runs (`handlers.json`);
/// the preferences read at every start, over `prefs.js` (`user.js`), which
/// can name one too (Mozilla's "Profiles" page); and the profile's NSS module
/// database, whose modules are libraries the browser loads into its own process
/// when it opens the database (NSS's shared database, `pkcs11.txt`).
const PROFILE_CHOICES: [&str; 3] = ["handlers.json", "user.js", "pkcs11.txt"];

/// A Gecko home's profile database: `profiles.ini`, which names the profile
/// folders and the default one loaded at the next start, and
/// `installs.ini`, its backup of each installation's default (Gecko's
/// `toolkit/profile/nsToolkitProfileService.cpp`, and its profile changes
/// page for Firefox 67).
const PROFILE_DATABASE: [&str; 2] = ["profiles.ini", "installs.ini"];

/// A browser's or mail reader's place in a Linux home, `rest` being the
/// path below it: `(true, what)` for a file that names a program it runs
/// later, `(false, what)` for a folder that is or holds one; None if
/// neither. The same holds below a snap's own homes, `snap/NAME/REVISION`
/// and `snap/NAME/common` (snapcraft's `SNAP_USER_DATA` and
/// `SNAP_USER_COMMON`), and a Flatpak's, `.var/app/ID`, whose
/// configuration folder is `config` (Flatpak's conventions); Chromium's
/// snap keeps its user data folder in its home's `chromium` (as reported,
/// unverified here). Firefox's snap reads the home's own `~/.mozilla`
/// through the desktop portal (as Canonical's developer reports).
fn browser_place(rest: &[&str]) -> Option<(bool, &'static str)> {
    let (inner, sandboxed) = match rest {
        ["snap"] | ["snap", _] | [".var"] | [".var", "app"] | [".var", "app", _] => return Some((false, MESSAGING_HOST_FOLDER)),
        ["snap", _, _, inner @ ..] | [".var", "app", _, inner @ ..] => (inner, true),
        _ => (rest, false),
    };
    let cfg = |c: &str| c == ".config" || (sandboxed && c == "config");
    let manifests = |m: &str| LINUX_GECKO.contains(&m);
    let file = |what| Some((true, what));
    let folder = Some((false, MESSAGING_HOST_FOLDER));
    let gecko = crate::browsers::LINUX_GECKO_PROFILES.iter().find_map(|p| inner.strip_prefix(*p));
    // A profile's own settings are no place here, unlike on macOS: the browser
    // saves them by a rename, which a session's browser would have held, so a
    // change of them by another program is told (`packaged`). An extension's
    // code changes only as the browser installs or updates it, and a session's
    // browser is refused such a profile's stores already (R-005).
    match crate::browsers::linux_extension(rest) {
        Some(true) => return file(BROWSER_EXTENSION),
        Some(false) => return Some((false, BROWSER_FOLDER)),
        None => {}
    }
    match inner {
        // Chromium's: `NativeMessagingHosts` in a user data folder below
        // the configuration folder, one deep, or two as Brave's.
        [c, _, "nativemessaginghosts", _, ..] | [c, _, _, "nativemessaginghosts", _, ..] if cfg(c) => file(MESSAGING_HOST),
        [b, "nativemessaginghosts", _, ..] if sandboxed && LINUX_CHROMIUM.contains(b) => file(MESSAGING_HOST),
        [m, f, _, ..] if manifests(m) && MOZILLA_MANIFESTS.contains(f) => file(MESSAGING_HOST),
        [".mozilla", "thunderbird", _, f] | [".thunderbird", _, f] if PROFILE_CHOICES.contains(f) => file(HANDLER_CHOICES),
        [".mozilla", "thunderbird", f] | [".thunderbird", f] if PROFILE_DATABASE.contains(f) => file(HANDLER_CHOICES),
        _ if gecko.is_some_and(|below| matches!(below, [_, f] if PROFILE_CHOICES.contains(f)) || matches!(below, [f] if PROFILE_DATABASE.contains(f))) => file(HANDLER_CHOICES),
        // The options the launchers of Arch Linux's packages start Chromium,
        // its kin and Electron with, which can name an extension to load.
        [c, f] if cfg(c) && f.ends_with("-flags.conf") => file(TOOL),
        // Chromium's NSS shared database, each of its files: its module
        // database names libraries the browser loads, the rest its trust
        // (Chromium's `docs/linux/cert_management.md`, `~/.pki/nssdb`, and
        // from M146 `~/.local/share/pki/nssdb`).
        [".pki", "nssdb", _] | [".local", "share", "pki", "nssdb", _] => file(NSS_DATABASE),
        // Other handlers' start files: mpv's scripts, loaded at every start
        // (mpv's manual); GTK 3's user settings, whose `gtk-modules` loads
        // modules into every GTK program (GTK's "Running GTK applications"; GTK
        // 4 has no modules, as recalled); and the user's Flatpak overrides,
        // applied at an application's next start (`flatpak-override(1)`).
        [c, "mpv", "scripts", _, ..] if cfg(c) => file(HANDLER_CHOICES),
        [c, "gtk-3.0", "settings.ini"] if cfg(c) => file(HANDLER_CHOICES),
        [".local", "share", "flatpak", "overrides", _] => file(HANDLER_CHOICES),
        // The folders that hold them, but for the configuration folder,
        // which the shared rules word.
        [] if sandboxed => folder,
        [".pki"] | [".pki", "nssdb"] | [".local", "share", "pki"] | [".local", "share", "pki", "nssdb"] => folder,
        [c, "mpv"] | [c, "mpv", "scripts", ..] | [c, "gtk-3.0"] if cfg(c) => folder,
        [".local", "share", "flatpak", "overrides"] => folder,
        [c, _, "nativemessaginghosts", ..] | [c, _, _, "nativemessaginghosts", ..] if cfg(c) => folder,
        [c, b] if cfg(c) && LINUX_CHROMIUM.contains(b) => folder,
        [c, "bravesoftware", _] if cfg(c) => folder,
        [c] if sandboxed && cfg(c) => folder,
        [b] | [b, "nativemessaginghosts", ..] if sandboxed && LINUX_CHROMIUM.contains(b) => folder,
        [m] if manifests(m) => folder,
        [m, f, ..] if manifests(m) && MOZILLA_MANIFESTS.contains(f) => folder,
        [".mozilla", "thunderbird"] | [".mozilla", "thunderbird", _] | [".thunderbird"] | [".thunderbird", _] => folder,
        _ if gecko.is_some_and(|below| below.len() < 2) => folder,
        [c, "mozilla"] if cfg(c) => folder,
        _ => None,
    }
}

/// A place [`browser_place`] names. The developer's browser writes its
/// extensions itself, so one is refused late only to a session.
fn browser_planted(what: &'static str) -> Planted {
    if what == BROWSER_EXTENSION || what == BROWSER_FOLDER { late_session(global(what)) } else { global(what) }
}

/// Firefox's folders of manifests on macOS, in `Mozilla` in the home's or
/// the system's `Application Support` (MDN, "Native manifests"): native
/// messaging hosts, managed storage and PKCS #11 modules.
const MACOS_MOZILLA_MANIFESTS: [&str; 3] = ["nativemessaginghosts", "managedstorage", "pkcs11modules"];

/// A browser's or mail reader's place in a macOS home, `rest` being the
/// path below it, as [`browser_place`] gives Linux's: `(true, what)` for a
/// file, `(false, what)` for a folder that is or holds one. Below each
/// Chromium root, a profile's settings and extensions' code, the root's
/// native messaging hosts, and Chrome's external extensions (Chrome's
/// "Install extensions" and native messaging pages); in each Gecko
/// browser's folder and Thunderbird's, the profile database and each
/// profile's handler choices, settings and extensions; and Firefox's
/// manifests and extensions in `Mozilla` (MDN). Their other channels', and
/// Thunderbird's place, by the same form, unverified.
fn macos_browser_place(rest: &[&str]) -> Option<(bool, &'static str)> {
    let file = |what| Some((true, what));
    let folder = |what| Some((false, what));
    let (gecko, app) = match rest {
        ["library", "thunderbird", inner @ ..] => (Some(inner), None),
        ["library", "application support", g, inner @ ..] if MACOS_GECKO.contains(g) => (Some(inner), None),
        ["library", "application support", app @ ..] => (None, Some(app)),
        _ => return None,
    };
    if let Some(inner) = gecko {
        return match inner {
            [f] if PROFILE_DATABASE.contains(f) => file(HANDLER_CHOICES),
            ["profiles", _, f] if PROFILE_CHOICES.contains(f) => file(HANDLER_CHOICES),
            ["profiles", _, "extensions.json"] => file(BROWSER_SETTINGS),
            ["profiles", _, "extensions", _, ..] => file(BROWSER_EXTENSION),
            [] | ["profiles"] | ["profiles", _] | ["profiles", _, "extensions"] => folder(BROWSER_FOLDER),
            _ => None,
        };
    }
    let app = app?;
    if let ["mozilla", inner @ ..] = app {
        return match inner {
            [m, _] if MACOS_MOZILLA_MANIFESTS.contains(m) => file(MESSAGING_HOST),
            ["extensions", _, ..] => file(BROWSER_EXTENSION),
            [] | ["extensions"] => folder(BROWSER_FOLDER),
            [m] if MACOS_MOZILLA_MANIFESTS.contains(m) => folder(MESSAGING_HOST_FOLDER),
            _ => None,
        };
    }
    if MACOS_CHROMIUM.iter().any(|r| app.len() < r.len() && app == &r[..app.len()]) {
        return folder(ABOVE);
    }
    let root = MACOS_CHROMIUM.iter().find(|r| app.len() >= r.len() && app[..r.len()] == ***r)?;
    match &app[root.len()..] {
        ["nativemessaginghosts", _] => file(MESSAGING_HOST),
        ["external extensions", _] if **root == ["google", "chrome"] => file(BROWSER_EXTENSION),
        [profile, "preferences" | "secure preferences"] if *profile != "nativemessaginghosts" => file(BROWSER_SETTINGS),
        [_, "extensions", _, ..] => file(BROWSER_EXTENSION),
        ["nativemessaginghosts"] => folder(MESSAGING_HOST_FOLDER),
        [] | [_] | [_, "extensions"] => folder(BROWSER_FOLDER),
        _ => None,
    }
}

/// The agents' npm packages, by name, with the agent each is and its owner
/// under R-013. A package whose program is another's, as `@opencode/cli-*`
/// is, goes by the name before its platform. Copilot CLI's, OpenCode's,
/// Cline's and OpenClaw's names are from their install pages, unverified
/// here.
const AGENT_PACKAGES: [(&[&str], AgentKind, Owner); 9] = [
    (&["@anthropic-ai", "claude-code"], AgentKind::ClaudeCode, CLAUDE),
    (&["@openai", "codex"], AgentKind::Codex, CODEX),
    (&["@google", "gemini-cli"], AgentKind::GeminiCli, GEMINI),
    (&["@github", "copilot"], AgentKind::CopilotCli, COPILOT),
    (&["opencode-ai"], AgentKind::OpenCode, OPENCODE),
    (&["@opencode", "cli"], AgentKind::OpenCode, OPENCODE),
    (&["cline"], AgentKind::Cline, CLINE),
    (&["@cline", "cli"], AgentKind::Cline, CLINE),
    (&["openclaw"], AgentKind::OpenClaw, OPENCLAW),
];

/// Whether `more` is what follows a package's name in that of its program's
/// package for Linux: `-linux-ARCH`, or Copilot CLI's `-linuxmusl-ARCH`.
fn for_linux(more: &str) -> bool {
    more.starts_with("-linux-") || more.starts_with("-linuxmusl-")
}

/// An agent's npm package that the components `all` name or lie in, where
/// npm puts one for a command: `PREFIX/lib/node_modules/NAME`, whatever the
/// prefix (`npm-folders(5)`: `{prefix}/lib/node_modules` on Unix), so nvm's,
/// fnm's, Volta's, a user prefix such as `~/.npm-global` and root's
/// `/usr/local` and `/usr` alike; and `npx`'s, below `~/.npm/_npx`. A
/// project's `node_modules` is neither. With it go its program's own
/// package for this platform ([`for_linux`]), to which its program is a
/// hard link, and the name npm gives it while it puts a new one in its
/// place, `.NAME-HASH`, by which one still running is then known. Gives how
/// many components name the package's folder.
fn agent_package(all: &[&str]) -> Option<(usize, AgentKind, Option<Owner>)> {
    let global = all.windows(2).position(|w| w == ["lib", "node_modules"]).map(|i| i + 2);
    let npx = || match below_home(Platform::Linux, all)? {
        [".npm", "_npx", _, "node_modules", rest @ ..] => Some(all.len() - rest.len()),
        _ => None,
    };
    let (at, owned) = global.map(|at| (at, true)).or_else(|| npx().map(|at| (at, false)))?;
    let rest = &all[at..];
    AGENT_PACKAGES
        .iter()
        .find(|(name, ..)| {
            let (scope, last) = name.split_at(name.len() - 1);
            let of_name = |x: &str| {
                x == last[0]
                    || x.strip_prefix(last[0]).is_some_and(for_linux)
                    || x.strip_prefix('.').and_then(|x| x.strip_prefix(last[0])).is_some_and(|more| more.starts_with('-'))
            };
            rest.starts_with(scope) && rest.get(scope.len()).is_some_and(|x| of_name(x))
        })
        .map(|(name, kind, owner)| (at + name.len(), *kind, owned.then_some(*owner)))
}

/// The folders in a Linux home that hold an editor's extensions, in
/// `extensions` inside each, its server's on a remote machine among them.
pub const LINUX_IDE_HOMES: [&str; 10] = [
    ".vscode",
    ".vscode-insiders",
    ".vscode-oss",
    ".vscode-server",
    ".vscode-server-insiders",
    ".vscodium-server",
    ".cursor",
    ".cursor-server",
    ".windsurf",
    ".windsurf-server",
];

/// A folder in a home, `rest` being the path below it, that an installer
/// other than npm keeps an agent's own program in, or one below it: the
/// agent, and how many components of `rest` name the folder. Homebrew's
/// casks and OpenCode's formula, an editor's extension that carries the program, and Codex's own
/// installer's. No session writes one, its own agent's neither: what puts a
/// new version there is the developer's editor, `brew` or installer.
///
/// pnpm's and Bun's are not here. Each makes the program a hard link to a
/// store that every session's own `pnpm install` or `bun install` writes and
/// links from, so a session could change it there first, and what keeps one
/// from it would break those installs.
fn agent_program_folder(rest: &[&str]) -> Option<(usize, AgentKind)> {
    let versioned = |x: &str, name: &str| x.strip_prefix(name).is_some_and(|more| more.is_empty() || more.starts_with('@'));
    match rest {
        [".linuxbrew", "caskroom", cask, ..] if versioned(cask, "claude-code") => Some((3, AgentKind::ClaudeCode)),
        [".linuxbrew", "caskroom", cask, ..] if versioned(cask, "codex") => Some((3, AgentKind::Codex)),
        [".linuxbrew", "caskroom", cask, ..] if versioned(cask, "copilot-cli") => Some((3, AgentKind::CopilotCli)),
        [".linuxbrew", "cellar", "opencode", ..] => Some((3, AgentKind::OpenCode)),
        [ide, "extensions", x, ..] if LINUX_IDE_HOMES.contains(ide) && x.starts_with("anthropic.claude-code-") => Some((3, AgentKind::ClaudeCode)),
        [ide, "extensions", x, ..] if LINUX_IDE_HOMES.contains(ide) && x.starts_with("openai.chatgpt-") => Some((3, AgentKind::Codex)),
        [".codex", "packages", "standalone", ..] => Some((3, AgentKind::Codex)),
        _ => None,
    }
}

/// Each folder above [`agent_program_folder`]'s, as far as the home, above
/// Claude Code's own builds and above `npx`'s packages. No session moves one or puts another over it,
/// the agent whose settings it holds neither, since that would put a
/// program of its own choosing in place.
fn above_agent_program(rest: &[&str]) -> Option<&'static str> {
    match rest {
        [".codex"] => Some(SETTINGS_FOLDER),
        [ide] if LINUX_IDE_HOMES.contains(ide) => Some(SETTINGS_FOLDER),
        [ide, "extensions"] if LINUX_IDE_HOMES.contains(ide) => Some(EXTENSION_FOLDER),
        // Claude Code's own builds are in `~/.local/share/claude/versions`.
        [".codex", "packages"] | [".linuxbrew"] | [".linuxbrew", "caskroom" | "cellar"] | [".local"] | [".local", "share"] => Some(AGENT_PROGRAM_FOLDER),
        [".npm"] | [".npm", "_npx"] | [".npm", "_npx", _] | [".npm", "_npx", _, "node_modules"] => Some(AGENT_PACKAGE_FOLDER),
        [".npm", "_npx", _, "node_modules", scope] if AGENT_PACKAGES.iter().any(|(name, ..)| name.len() > 1 && name[0] == *scope) => Some(AGENT_PACKAGE_FOLDER),
        _ => None,
    }
}

/// A version manager's own Node.js in a home, `rest` being the path below
/// it: nvm's, fnm's, asdf's and Volta's layouts (each from its own
/// documentation as recalled, unverified here).
fn node_install(rest: &[&str]) -> bool {
    matches!(
        rest,
        [".nvm", "versions", "node", _, "bin", "node"]
            | [".local", "share", "fnm", "node-versions", _, "installation", "bin", "node"]
            | [".fnm", "node-versions", _, "installation", "bin", "node"]
            | [".asdf", "installs", "nodejs", _, "bin", "node"]
            | [".volta", "tools", "image", "node", _, "bin", "node"]
    )
}

/// On Linux, a file of an agent's own npm package, the agent's own as its
/// settings are; the Node.js a version manager put in a home, which runs
/// such a package, refused to every session; and the other programs in
/// nvm's and fnm's folders of programs, which they put on the PATH.
fn linux_agent_install(all: &[&str]) -> Option<Planted> {
    if let Some((n, _, owner)) = agent_package(all)
        && all.len() > n
    {
        // npx installs as the developer works, as an editor does below.
        return Some(Planted { owner, late_session_only: owner.is_none(), ..global(AGENT_PACKAGE) });
    }
    let rest = below_home(Platform::Linux, all)?;
    if agent_program_folder(rest).is_some_and(|(n, _)| rest.len() > n) {
        return Some(late_session(global(AGENT_PROGRAM)));
    }
    if node_install(rest) {
        return Some(global(NODE_FOR_AGENTS));
    }
    match rest {
        [".nvm", "versions", "node", _, "bin", _]
        | [".local", "share", "fnm", "node-versions", _, "installation", "bin", _]
        | [".fnm", "node-versions", _, "installation", "bin", _] => Some(program(PROGRAM)),
        _ => None,
    }
}

/// The folders that hold [`linux_agent_install`]'s files, or are above one.
fn linux_agent_install_folder(all: &[&str]) -> Option<Planted> {
    if let Some((_, _, owner)) = agent_package(all) {
        return Some(Planted { owner, ..global(AGENT_PACKAGE_FOLDER) });
    }
    if let [.., "lib", "node_modules", scope] = all
        && AGENT_PACKAGES.iter().any(|(name, ..)| name.len() > 1 && name[0] == *scope)
    {
        return Some(global(AGENT_PACKAGE_FOLDER));
    }
    if let [.., "lib", "node_modules"] = all {
        return Some(global(AGENT_PACKAGE_FOLDER));
    }
    let rest = below_home(Platform::Linux, all)?;
    if let Some(what) = agent_program_folder(rest).map(|_| AGENT_PROGRAM_FOLDER).or_else(|| above_agent_program(rest)) {
        return Some(global(what));
    }
    // Each folder down to a version's `bin` and `lib`, and no further, so
    // that npm's own renames inside `lib/node_modules`, as an agent's
    // `npm install -g` makes them, put no folder above a place.
    match rest {
        [".nvm"]
        | [".nvm", "versions"]
        | [".nvm", "versions", "node"]
        | [".nvm", "versions", "node", _]
        | [".nvm", "versions", "node", _, "bin" | "lib"]
        | [".local", "share", "fnm"]
        | [".local", "share", "fnm", "node-versions"]
        | [".local", "share", "fnm", "node-versions", _]
        | [".local", "share", "fnm", "node-versions", _, "installation"]
        | [".local", "share", "fnm", "node-versions", _, "installation", "bin" | "lib"]
        | [".fnm"]
        | [".fnm", "node-versions"]
        | [".fnm", "node-versions", _]
        | [".fnm", "node-versions", _, "installation"]
        | [".fnm", "node-versions", _, "installation", "bin" | "lib"]
        | [".asdf"]
        | [".asdf", "installs"]
        | [".asdf", "installs", "nodejs"]
        | [".asdf", "installs", "nodejs", _]
        | [".asdf", "installs", "nodejs", _, "bin" | "lib"]
        | [".volta"]
        | [".volta", "tools"]
        | [".volta", "tools", "image"]
        | [".volta", "tools", "image", "node"]
        | [".volta", "tools", "image", "node", _]
        | [".volta", "tools", "image", "node", _, "bin" | "lib"]
        | [".volta", "tools", "image", "packages", ..] => Some(global(NODE_FOLDER)),
        _ => None,
    }
}

/// Which agent's own npm package `path` lies in on Linux, if any.
pub fn agent_package_on_linux(path: &str) -> Option<AgentKind> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    agent_package(&all).filter(|(n, ..)| all.len() > *n).map(|(_, kind, _)| kind)
}

/// The names an agent's native program has where an installer keeps it.
/// Guard gives a file it moves aside another name, which none of these is.
const PROGRAM_NAMES: [&str; 9] = ["claude", "claude.exe", "codex", "copilot", "opencode", "opencode.exe", ".opencode", "cline", ".cline"];

/// How a program at a path is an agent's own on Linux ([`agent_program_on_linux`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentProgram {
    pub kind: AgentKind,
    /// The agent's program itself by its name, not another file of its package.
    pub named: bool,
    /// In a place where even its path counts for nothing unless Guard
    /// watches the file system it is on. The agent's own installer's builds
    /// and npm's global packages were its own by their path before Guard
    /// knew their files, and still are where it does not watch.
    pub by_file: bool,
}

/// Whether `path` on Linux is where the agent `kind`'s own installer puts
/// its program in a home, where R-013 tells of a session's write and does
/// not refuse it: OpenCode's `~/.opencode/bin`, which OpenCode updates from
/// its own session, and Copilot CLI's and Kiro CLI's `~/.local/bin`, which
/// every tool shares.
pub fn agent_program_told_on_linux(kind: AgentKind, path: &str) -> bool {
    let Some(parts) = crate::normalise(path) else { return false };
    match below_home(Platform::Linux, &parts).map(|r| r.iter().map(String::as_str).collect::<Vec<_>>()).as_deref() {
        Some([".opencode", "bin", "opencode"]) => kind == AgentKind::OpenCode,
        Some([".local", "bin", "copilot"]) => kind == AgentKind::CopilotCli,
        Some([".local", "bin", "kiro-cli" | "kiro-cli-chat" | "qchat"]) => kind == AgentKind::KiroCli,
        _ => false,
    }
}

/// The agent whose own native program is at `path` on Linux, in a place
/// R-013 keeps: Claude Code's own builds, an agent's npm package, or where
/// Homebrew, an editor's extension or Codex's installer puts one.
pub fn agent_program_on_linux(path: &str) -> Option<AgentProgram> {
    if is_claude_build_on_linux(path) {
        return Some(AgentProgram { kind: AgentKind::ClaudeCode, named: true, by_file: false });
    }
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let named = all.last().is_some_and(|x| PROGRAM_NAMES.contains(x));
    if let Some((_, kind, owner)) = agent_package(&all).filter(|(n, ..)| all.len() > *n) {
        return (named || owner.is_some()).then_some(AgentProgram { kind, named, by_file: owner.is_none() });
    }
    let rest = below_home(Platform::Linux, &all)?;
    let (n, kind) = agent_program_folder(rest)?;
    (named && rest.len() > n).then_some(AgentProgram { kind, named, by_file: true })
}

/// Whether a program kept at `from` on Linux, given the name `to`, is still
/// in its own agent's one npm install: Claude Code's package names its
/// program so, a hard link to its package for this platform, in it or, as
/// `npx` installs it, beside it, by an install script the developer's `npm`
/// runs. Any session may, since the file is the one known. Another install's
/// program is not the same: an old version's, or another prefix's.
pub fn same_agent_program_on_linux(from: &str, to: &str) -> bool {
    fn program(p: &str) -> Option<(AgentKind, Vec<&str>, &str)> {
        let kind = agent_program_on_linux(p).filter(|a| a.named)?.kind;
        let parts = crate::normalise(p)?;
        let folder = agent_package(&parts.iter().map(String::as_str).collect::<Vec<_>>())?.0;
        // As they are spelt, since two installs may differ in case alone.
        let mut spelt: Vec<&str> = p.split('/').filter(|x| !x.is_empty()).collect();
        if spelt.len() != parts.len() {
            return None;
        }
        spelt.truncate(folder);
        let name = spelt.pop()?;
        Some((kind, spelt, name))
    }
    let (Some((kind, folder, name)), Some((to_kind, to_folder, to_name))) = (program(from), program(to)) else { return false };
    let its_platforms = name.strip_prefix(to_name).is_some_and(|more| more.is_empty() || for_linux(more));
    kind == to_kind && folder == to_folder && its_platforms
}

/// Whether `from` is a temporary copy of `to` beside it, `to`'s name with
/// `.tmp` and perhaps more after it, in a place on Linux that one agent's own process
/// alone may write: as Claude Code writes a build of its own, or a skill, and
/// renames it. A session may write no such file anywhere else.
pub fn own_temporary_on_linux(from: &str, to: &str) -> bool {
    let (Some((folder, copy)), Some((to_folder, name))) = (from.rsplit_once('/'), to.rsplit_once('/')) else { return false };
    let beside = folder == to_folder && !name.is_empty() && copy.strip_prefix(name).and_then(|more| more.strip_prefix(".tmp")).is_some_and(|more| more.is_empty() || more.starts_with('.'));
    let owner = |p: &str| planted_on(Platform::Linux, p).filter(|p| !p.project_relative)?.owner;
    beside && owner(from).is_some_and(|o| owner(to) == Some(o))
}

/// The kinds of file ([`FILE_KINDS`]) that are an agent's own program.
pub const AGENT_PROGRAM_KINDS: [&str; 3] = [AGENT_PACKAGE, AGENT_PROGRAM, CLAUDE_BUILD];

/// Whether the file at `path` on Linux is an agent's own program itself,
/// asked of every file learnt, so by its last name first.
pub fn is_agent_program_on_linux(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or_default();
    (PROGRAM_NAMES.iter().any(|n| last.eq_ignore_ascii_case(n)) || path.contains("/versions/")) && agent_program_on_linux(path).is_some_and(|p| p.named)
}

/// Whether the file at `path` on Linux is the `package.json` right in an
/// agent's own npm package. npm puts one in every package, so by it the
/// install of an agent that is a script is known too, whatever the script is
/// called.
pub fn is_agent_manifest_on_linux(path: &str) -> bool {
    path.ends_with("/package.json")
        && crate::normalise(path).is_some_and(|parts| {
            let all: Vec<&str> = parts.iter().map(String::as_str).collect();
            agent_package(&all).is_some_and(|(n, ..)| all.len() == n + 1)
        })
}

/// Whether the file at `path` on Linux tells that an agent is installed there:
/// its own native program, or its npm package's manifest.
pub fn marks_agent_install_on_linux(path: &str) -> bool {
    is_agent_program_on_linux(path) || is_agent_manifest_on_linux(path)
}

/// Whether a folder at `path` on Linux may hold an agent's own native
/// program ([`agent_program_on_linux`]).
pub fn holds_agent_program_on_linux(path: &str) -> bool {
    holds_planted_on(Platform::Linux, path).is_some_and(|p| [AGENT_PROGRAM_FOLDER, AGENT_PACKAGE_FOLDER, CLAUDE_BUILD_FOLDER].contains(&p.what))
}

/// Whether the start's look for agents' programs goes into the folder at
/// `path`: one that may hold one, one above such, a version manager's of
/// Node.js, and, since npm's prefix may be any folder, any no deeper than
/// `depth` below a home and the `lib` in each.
pub fn leads_to_agent_program_on_linux(path: &str, depth: usize) -> bool {
    let near = || {
        let parts = crate::normalise(path)?;
        let rest = below_home(Platform::Linux, &parts)?.iter().map(String::as_str).collect::<Vec<_>>();
        Some(rest.len() <= depth || (rest.len() == depth + 1 && rest[depth] == "lib") || rest.starts_with(&[".local", "share", "mise", "installs"]) && rest.len() <= 7)
    };
    holds_agent_program_on_linux(path)
        || holds_planted_on(Platform::Linux, path).is_some_and(|p| p.what == NODE_FOLDER)
        || near().unwrap_or(false)
}

/// Whether a folder renamed to `path` may, by that name alone, have put an
/// agent's npm package where one is kept: npm's `lib`, with `node_modules`
/// in it already. A write there, and a rename to any other of the names, is
/// refused or held as it is made.
pub fn may_be_npm_library_on_linux(path: &str) -> bool {
    path.ends_with("/lib")
}

/// Why the agent program at `path`, in no place [`agent_program_on_linux`]
/// names, is not trusted with its agent's saved login, for a line that
/// names the program first.
pub fn why_not_kept_on_linux(path: &str) -> &'static str {
    let parts = crate::normalise(path).unwrap_or_default();
    let has = |names: &[&str]| parts.iter().any(|p| names.contains(&p.as_str()));
    if has(&[".pnpm", "pnpm"]) {
        "pnpm keeps its files in a store that every session's installs write to"
    } else if has(&[".bun"]) {
        "Bun keeps its files in a store that every session's installs write to"
    } else {
        "other programs can change it where it is installed"
    }
}

/// What to do about it.
pub const KEPT_INSTALLS: &str = "to give it its login back, install it with its own installer or npm install -g";

/// Whether `path` is a version manager's own Node.js in a home on Linux,
/// which no session may write.
pub fn is_node_install_on_linux(path: &str) -> bool {
    crate::normalise(path).is_some_and(|parts| {
        let all: Vec<&str> = parts.iter().map(String::as_str).collect();
        below_home(Platform::Linux, &all).is_some_and(node_install)
    })
}

/// A folder in a Linux home folder that holds [`linux_home_planted`]'s
/// files, or is above one but for the home's `.config` and `.local/share`,
/// which the shared rules word.
fn linux_home_holds(rest: &[&str]) -> Option<Planted> {
    match rest {
        [".config", "systemd"]
        | [".config", "systemd", "user" | "user.control", ..]
        | [".local", "share", "systemd"]
        | [".local", "share", "systemd", "user", ..] => Some(global(SYSTEMD_FOLDER)),
        [".config", "environment.d"] => Some(global(ENVIRONMENT_FOLDER)),
        [".config", "autostart"] => Some(global(AUTOSTART_FOLDER)),
        [".local", "share", "fish"] | [".local", "share", "fish", "vendor_conf.d" | "vendor_functions.d", ..] => Some(global(PROFILE_FOLDER)),
        [".local", "share", "claude"] | [".local", "share", "claude", "versions", ..] => {
            Some(Planted { owner: Some(CLAUDE), ..global(CLAUDE_BUILD_FOLDER) })
        }
        [".config", "systemd", "user.conf.d"] => Some(global(SYSTEMD_FOLDER)),
        [".local", "share", "applications" | "nautilus" | "dbus-1" | "bash-completion", ..] | [".config", "dconf"] => Some(global(DESKTOP_FOLDER)),
        [".config", "plasma-workspace", ..] | [".config", "autostart-scripts"] | [".oh-my-zsh", ..] => Some(global(PROFILE_FOLDER)),
        // An extension's own files are known by their place alone, so the
        // start's walk does not go into the many folders of its code.
        _ => browser_place(rest).filter(|(_, what)| *what != BROWSER_EXTENSION).map(|(_, what)| browser_planted(what)),
    }
}

/// A file that runs code later at a fixed place in a home folder, `rest`
/// being the path below it. `~/Library` is macOS's alone.
fn home_planted(platform: Platform, rest: &[&str]) -> Option<Planted> {
    if platform.macos_only(rest) {
        return None;
    }
    if let Some(p) = home_place(rest, true) {
        return Some(in_place(p, false));
    }
    if let Some(p) = home_settings(rest, false) {
        return Some(p);
    }
    if platform == Platform::Linux
        && let Some(p) = linux_home_planted(rest)
    {
        return Some(p);
    }
    if platform == Platform::MacOs
        && let Some((true, what)) = macos_browser_place(rest)
    {
        return Some(late_session(global(what)));
    }
    match rest {
        ["library", "launchagents", _, ..] => Some(global(STARTUP)),
        ["library", "frameworks", ..] if library(rest) => Some(late_session(installed(LIBRARY))),
        ["library", "application support", LOGIN_ITEMS_HOME, _, ..] => Some(global(LOGIN_ITEMS)),
        // What a click in the Dock starts.
        ["library", "preferences", "com.apple.dock.plist"] => Some(late_session(installed(DOCK))),
        [ide, "extensions", _, ..] if IDE_HOMES.contains(ide) => Some(local(EXTENSION)),
        _ if jetbrains_plugins(platform, rest).is_some_and(|below| !below.is_empty()) => Some(local(EXTENSION)),
        ["bin", _] => Some(program(PROGRAM)),
        _ if node_version(rest).is_some_and(|inner| matches!(inner, ["bin", _])) => Some(program(PROGRAM)),
        [tool, "bin", _] if HOME_TOOLS.contains(tool) => Some(program(PROGRAM)),
        [name] if PROFILES.contains(name) || OTHER_PROFILES.contains(name) => Some(global(PROFILE)),
        [".config", "fish", "config.fish"] | [".config", "fish", "conf.d" | "functions", _, ..] => Some(global(PROFILE)),
        [".ssh", "authorized_keys" | "authorized_keys2" | "rc"] => Some(global(SSH_LOGIN)),
        // `Match exec`, `ProxyCommand` and `LocalCommand` run commands.
        [".ssh", "config"] | [".ssh", "config.d", _, ..] => Some(global(SSH_CONFIG)),
        [".gitconfig"] | [".config", "git", "config"] => Some(global(GIT_CONFIG)),
        [".claude", "settings.json"] => Some(Planted { owner: Some(CLAUDE), ..global(SETTINGS) }),
        [".claude.json"] => Some(Planted {
            owner: Some(CLAUDE),
            state: true,
            ..global(CLAUDE_STATE)
        }),
        [".codex", "config.toml"] => Some(Planted { owner: Some(CODEX), ..global(SETTINGS) }),
        [".vimrc"] | [".vim", "plugin", _, ..] => Some(global(SETTINGS)),
        [".config", "nvim", "init.vim" | "init.lua"] | [".config", "nvim", "plugin", _, ..] => Some(global(SETTINGS)),
        ["library", "application support", "code" | "cursor", "user", "tasks.json" | "settings.json" | "keybindings.json"] => {
            Some(global(SETTINGS))
        }
        ["library", "application support", "iterm2", "scripts", "autolaunch", _, ..] => Some(global(STARTUP)),
        // Each names or runs a program: a build wrapper or runner, Yarn
        // itself, `run-shell`, a PIN entry program, or the commands a
        // debugger, Ruby, R or psql runs as it starts.
        [".cargo", "config.toml" | "config"] | [".yarnrc.yml" | ".yarnrc"] => Some(global(TOOL)),
        [".tmux.conf"] | [".config", "tmux", "tmux.conf"] | [".gnupg", "gpg-agent.conf"] => Some(global(TOOL)),
        [".lldbinit" | ".gdbinit" | ".irbrc" | ".pryrc" | ".rprofile" | ".psqlrc"] => Some(global(TOOL)),
        _ => None,
    }
}

/// A project-relative file, by the end of its path, or by the agent place
/// it lies in.
fn project_relative(platform: Platform, all: &[&str]) -> Option<Planted> {
    if let Some(p) = project_place(platform, all, true) {
        return Some(in_place(p, false));
    }
    if let Some(p) = project_settings(platform, all, false) {
        return Some(p);
    }
    let claude = Planted { owner: Some(CLAUDE), ..local(SETTINGS) };
    match all {
        [.., ".claude", "settings.json" | "settings.local.json"] => return Some(claude),
        [.., ".mcp.json"] | [.., ".cursor", "mcp.json"] | [.., ".gemini", "settings.json"] => return Some(local(SETTINGS)),
        [.., ".codex", "config.toml"] => return Some(Planted { owner: Some(CODEX), ..local(SETTINGS) }),
        [.., ".vscode", "tasks.json" | "settings.json"] => return Some(local(SETTINGS)),
        [.., ".github", "copilot-instructions.md"] => return Some(local(INSTRUCTIONS)),
        // A project's build and package manager settings, which can name a
        // build wrapper, Yarn itself or a script shell. `~/.npmrc` is the npm
        // token's file (R-003), and the home's others are global.
        [.., ".cargo", "config.toml" | "config"] | [.., ".yarnrc.yml"] => return Some(local(TOOL)),
        [.., ".npmrc"] if below_home(platform, all) != Some(&[".npmrc"][..]) => return Some(local(TOOL)),
        _ => {}
    }
    // Anything in `.cursor/rules` or `.github/workflows`, and any hook but
    // git's inert samples.
    let under = |a: &str, b: &str| all.windows(2).position(|w| w == [a, b]).is_some_and(|i| all.len() > i + 2);
    if under(".cursor", "rules") {
        return Some(local(INSTRUCTIONS));
    }
    if under(".github", "workflows") {
        return Some(local(WORKFLOW));
    }
    if under(".git", "hooks") && !all.last().is_some_and(|n| n.ends_with(".sample")) {
        return Some(local(GIT_HOOK));
    }
    None
}

/// Whether a folder at `path` would hold files that run code later, by the
/// rules above: a folder they name, such as `~/Library/LaunchAgents`, any
/// `.git/hooks` or `~/.local/bin`, or a folder above one that a fixed path
/// names, such as `~/.config` or a home folder. A folder above a project's
/// own settings could be any folder at all, so only the folders those rules
/// name count. The kind is worded for the folder, and is the strictest of
/// the files it would hold. The places are the host's
/// ([`holds_planted_on`]).
pub fn holds_planted(path: &str) -> Option<Planted> {
    holds_planted_on(RULES, path)
}

/// Whether the walk of a folder a session put in place enters the folder at
/// `path`: wherever the start's walk does ([`holds_planted_on`]), and into
/// every folder that is itself in a place, such as an extension's version
/// folder or a kernel's modules, which the start's walk leaves to their
/// names alone.
pub fn hold_descends_on(platform: Platform, path: &str) -> bool {
    holds_planted_on(platform, path).is_some() || planted_on(platform, path).is_some()
}

/// [`holds_planted`] with the places of `platform`.
pub fn holds_planted_on(platform: Platform, path: &str) -> Option<Planted> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    if platform == Platform::Linux
        && let Some(p) = linux_agent_install_folder(&all)
    {
        return Some(p);
    }
    let fixed = match below_home(platform, &all) {
        Some(rest) => home_holds(platform, rest),
        None => system_holds(platform, &all),
    };
    if fixed.is_some() {
        return fixed;
    }
    // A project's own: the folder itself, or `.cursor/rules`, `.git/hooks`,
    // `.github/workflows` or an agent place, or any folder inside them.
    let within = |a: &str, b: &str| all.windows(2).any(|w| w == [a, b]);
    let loads = project_place(platform, &all, false);
    let settings = project_settings(platform, &all, true);
    let project = match all.as_slice() {
        _ if within(".cursor", "rules") => Some(local(INSTRUCTIONS_FOLDER)),
        _ if within(".git", "hooks") => Some(local(GIT_HOOK_FOLDER)),
        _ if within(".github", "workflows") => Some(local(WORKFLOW_FOLDER)),
        _ if loads.is_some() => loads.map(|p| in_place(p, true)),
        _ if settings.is_some() => settings,
        [.., ".claude"] => Some(Planted { owner: Some(CLAUDE), ..local(SETTINGS_FOLDER) }),
        [.., ".cursor" | ".gemini" | ".vscode" | ".kiro"] => Some(local(SETTINGS_FOLDER)),
        [.., ".github"] => Some(local(GITHUB_FOLDER)),
        [.., ".git"] => Some(local(GIT_HOOK_FOLDER)),
        [.., ".cargo"] => Some(local(TOOL_FOLDER)),
        _ if above_project_place(platform, &all) => Some(Planted { loaded: true, ..local(LOADS_ABOVE) }),
        [.., ".codex"] => Some(Planted { owner: Some(CODEX), ..local(SETTINGS_FOLDER) }),
        _ => None,
    };
    project.or_else(|| installed_folder(platform, &all)).or_else(|| starts::holds(platform, &all))
}

/// A folder outside the homes that holds such files, or is above one.
fn system_holds(platform: Platform, all: &[&str]) -> Option<Planted> {
    if platform == Platform::Linux {
        return match all {
            _ if all.is_empty() || platform.homes_folder(all) => Some(global(ABOVE)),
            ["usr"] | ["usr", "local"] | ["usr", "local", "bin" | "sbin"] => Some(program(PROGRAM_FOLDER)),
            ["etc"] | ["etc", "xdg"] | ["var"] | ["var", "spool"] => Some(global(ABOVE)),
            ["etc", "systemd"]
            | ["etc", "systemd", "system" | "system.control" | "user", ..]
            | ["etc", "xdg", "systemd", ..]
            | ["usr", "local", "lib", "systemd"]
            | ["usr", "local", "lib", "systemd", "system" | "user", ..] => Some(global(SYSTEMD_FOLDER)),
            ["etc", "environment.d"] => Some(global(ENVIRONMENT_FOLDER)),
            ["etc", "xdg", "autostart"] => Some(global(AUTOSTART_FOLDER)),
            ["etc", "profile.d"] | ["etc", "zsh"] | ["etc", "fish", ..] => Some(global(PROFILE_FOLDER)),
            ["var", "spool", "cron", ..] | ["etc", "cron.d" | "cron.hourly" | "cron.daily" | "cron.weekly" | "cron.monthly"] => {
                Some(global(SCHEDULED_FOLDER))
            }
            ["etc", "claude-code" | "codex" | "gemini-cli" | "opencode", ..] => Some(global(SETTINGS_FOLDER)),
            _ => linux_system_holds(all),
        };
    }
    match crate::below_etc(platform, all) {
        Some([]) => return Some(late_session(global(ABOVE))),
        Some(["pam.d"]) => return Some(late_session(global(PAM_FOLDER))),
        Some(["emond.d", ..]) => return Some(late_session(global(SYSTEM_START_FOLDER))),
        _ => {}
    }
    match all {
        [] | ["users"] => Some(global(ABOVE)),
        ["usr", "local", "etc"] => Some(late_session(global(ABOVE))),
        ["usr", "local", "etc", "pam.d"] | ["usr", "local", "lib", "pam"] | ["opt", "homebrew", "lib", "pam"] => Some(late_session(global(PAM_FOLDER))),
        ["library", "security"] | ["library", "security", "securityagentplugins", ..] => Some(late_session(global(AUTHORISATION_FOLDER))),
        ["library", "extensions" | "stagedextensions" | "systemextensions", ..] => Some(late_session(global(KERNEL_EXTENSION_FOLDER))),
        ["library", "application support"] | ["library", "google"] => Some(late_session(global(ABOVE))),
        ["library", "application support", "google"]
        | ["library", "application support", "google", "chrome"]
        | ["library", "application support", "google", "chrome", "external extensions"]
        | ["library", "google", "chrome"]
        | ["library", "google", "chrome", "nativemessaginghosts"]
        | ["library", "application support", "chromium"]
        | ["library", "application support", "chromium", "nativemessaginghosts"]
        | ["library", "application support", "mozilla"]
        | ["library", "application support", "mozilla", "extensions", ..] => Some(late_session(global(BROWSER_FOLDER))),
        ["library", "application support", "mozilla", m] if MACOS_MOZILLA_MANIFESTS.contains(m) => Some(late_session(global(MESSAGING_HOST_FOLDER))),
        ["library", "managed preferences", ..] => Some(late_session(global(MANAGED_PREFERENCES_FOLDER))),
        ["library"] | ["library", "launchagents" | "launchdaemons"] => Some(global(STARTUP_FOLDER)),
        ["library", "startupitems", ..] => Some(late_session(global(SYSTEM_START_FOLDER))),
        ["opt", "homebrew", "etc", "ssh"] | ["usr", "local", "etc", "ssh"] => Some(late_session(installed(SYSTEM_SETTINGS_FOLDER))),
        ["opt", "homebrew", "etc"] => Some(late_session(installed(TOOL_FOLDER))),
        ["opt", "homebrew", "etc", "wireguard" | "openvpn", ..] | ["usr", "local", "etc", "wireguard" | "openvpn", ..] => Some(late_session(installed(TOOL_FOLDER))),
        ["opt", "homebrew", "etc", ssl] | ["usr", "local", "etc", ssl] if ssl.starts_with("openssl") => Some(late_session(installed(TOOL_FOLDER))),
        // `lib` is a folder of installed code beside.
        _ if library_folder(all) && all.last() != Some(&"lib") => Some(late_session(installed(LIBRARY_FOLDER))),
        ["opt"] | ["opt", "homebrew"] | ["opt", "homebrew", "bin" | "sbin"] => Some(program(PROGRAM_FOLDER)),
        ["usr"] | ["usr", "local"] | ["usr", "local", "bin" | "sbin"] => Some(program(PROGRAM_FOLDER)),
        // `/private` and `/private/var` hold Guard's files, so are R-008's.
        ["private", "var", "db"] | ["var", "db"] | ["usr", "lib"] => Some(global(ABOVE)),
        ["private", "var", "db", LOGIN_ITEMS_SYSTEM, ..] | ["var", "db", LOGIN_ITEMS_SYSTEM, ..] => Some(global(LOGIN_ITEMS_FOLDER)),
        ["private", "var", "at"]
        | ["var", "at"]
        | ["usr", "lib", "cron"]
        | ["private", "var", "at", "tabs" | "jobs", ..]
        | ["var", "at", "tabs" | "jobs", ..]
        | ["usr", "lib", "cron", "tabs" | "jobs", ..] => Some(global(SCHEDULED_FOLDER)),
        _ => None,
    }
}

/// What of `rest`, a path below a home, is in a Node.js version nvm or fnm
/// keeps there, whose `bin` they put on the PATH. Linux's are
/// [`linux_agent_install`]'s, which it asks first.
fn node_version<'a, 'b>(rest: &'b [&'a str]) -> Option<&'b [&'a str]> {
    match rest {
        [".nvm", "versions", "node", _, inner @ ..]
        | [".fnm", "node-versions", _, "installation", inner @ ..]
        | [".local", "share", "fnm", "node-versions", _, "installation", inner @ ..]
        | ["library", "application support", "fnm", "node-versions", _, "installation", inner @ ..] => Some(inner),
        _ => None,
    }
}

/// A folder in a home folder that holds such files, or is above one, `rest`
/// being the path below the home. `~/Library` is macOS's alone.
fn home_holds(platform: Platform, rest: &[&str]) -> Option<Planted> {
    if platform.macos_only(rest) {
        return None;
    }
    if let Some(p) = home_place(rest, false) {
        return Some(in_place(p, true));
    }
    if let Some(p) = home_settings(rest, true) {
        return Some(p);
    }
    if platform == Platform::Linux
        && let Some(p) = linux_home_holds(rest)
    {
        return Some(p);
    }
    if platform == Platform::MacOs
        && let Some((_, what)) = macos_browser_place(rest)
    {
        return Some(late_session(global(what)));
    }
    match rest {
        [] | [".config"] | ["library", "application support"] => Some(global(ABOVE)),
        ["library"] | ["library", "launchagents"] => Some(global(STARTUP_FOLDER)),
        ["library", "frameworks", ..] if library_folder(rest) => Some(late_session(installed(LIBRARY_FOLDER))),
        ["library", "application support", LOGIN_ITEMS_HOME, ..] => Some(global(LOGIN_ITEMS_FOLDER)),
        [ide, "extensions", ..] if IDE_HOMES.contains(ide) => Some(local(EXTENSION_FOLDER)),
        ["library", "application support", "jetbrains"] | [".local", "share", "jetbrains"] => Some(local(EXTENSION_FOLDER)),
        ["library", "application support", "jetbrains", editor] if versioned(editor) => Some(local(EXTENSION_FOLDER)),
        _ if jetbrains_plugins(platform, rest).is_some() => Some(local(EXTENSION_FOLDER)),
        // Cursor's holds its agent's skills and subagents too, so is global.
        [".cursor"] => Some(global(SETTINGS_FOLDER)),
        [ide] if IDE_HOMES.contains(ide) => Some(local(SETTINGS_FOLDER)),
        [".config", "fish"] | [".config", "fish", "conf.d" | "functions", ..] => Some(global(PROFILE_FOLDER)),
        [".config", "git"] => Some(global(GIT_CONFIG_FOLDER)),
        [".ssh"] | [".ssh", "config.d", ..] => Some(global(SSH_FOLDER)),
        [".claude"] => Some(Planted { owner: Some(CLAUDE), ..global(SETTINGS_FOLDER) }),
        [".codex"] => Some(Planted { owner: Some(CODEX), ..global(SETTINGS_FOLDER) }),
        [".vim"] | [".vim", "plugin", ..] | [".config", "nvim"] | [".config", "nvim", "plugin", ..] => Some(global(SETTINGS_FOLDER)),
        ["library", "application support", "code" | "cursor"] | ["library", "application support", "code" | "cursor", "user"] => {
            Some(global(SETTINGS_FOLDER))
        }
        ["library", "application support", "iterm2"]
        | ["library", "application support", "iterm2", "scripts"]
        | ["library", "application support", "iterm2", "scripts", "autolaunch", ..] => Some(global(STARTUP_FOLDER)),
        [".config", "tmux"] | [".gnupg"] => Some(global(TOOL_FOLDER)),
        ["bin"] => Some(program(PROGRAM_FOLDER)),
        [".nvm", "versions"]
        | [".nvm", "versions", "node"]
        | [".fnm"]
        | [".fnm", "node-versions"]
        | [".fnm", "node-versions", _]
        | [".local", "share", "fnm"]
        | [".local", "share", "fnm", "node-versions"]
        | [".local", "share", "fnm", "node-versions", _]
        | ["library", "application support", "fnm"]
        | ["library", "application support", "fnm", "node-versions"]
        | ["library", "application support", "fnm", "node-versions", _] => Some(program(PROGRAM_FOLDER)),
        _ if node_version(rest).is_some_and(|inner| matches!(inner, [] | ["bin"])) => Some(program(PROGRAM_FOLDER)),
        // Cargo's holds its settings beside its programs, so is global.
        [".cargo"] => Some(global(ABOVE)),
        [tool] | [tool, "bin"] if HOME_TOOLS.contains(tool) => Some(program(PROGRAM_FOLDER)),
        // Above Cline's own settings file.
        [".cline", "data"] | [".cline", "data", "settings"] => Some(global(SETTINGS_FOLDER)),
        // Above an agent place, such as `~/.copilot` or `~/.gemini`.
        _ if above_home_place(rest) => Some(Planted { loaded: true, ..global(LOADS_ABOVE) }),
        _ => None,
    }
}

/// Whether putting something at `path` puts a file that runs code later in
/// place: a write to such a file, or with `folder`, a folder or symbolic
/// link put where it would hold some ([`holds_planted`]). The places are
/// the host's ([`places_on`]).
pub fn places(path: &str, folder: bool) -> bool {
    places_on(RULES, path, folder)
}

/// [`places`] with the places of `platform`.
pub fn places_on(platform: Platform, path: &str, folder: bool) -> bool {
    planted_on(platform, path).is_some() || (folder && holds_planted_on(platform, path).is_some())
}

/// The folder on the PATH that a program at `path`, or a folder put at
/// `path`, puts programs in; or for installed code, the folder of it that
/// `path` lies in ([`installed_top`]), or the folder put at `path` above
/// one. By it an agent session is told once ([`told_once_by`]). None for
/// anything else. The places are the host's ([`program_folder_on`]).
pub fn program_folder(path: &str) -> Option<String> {
    program_folder_on(RULES, path)
}

/// [`program_folder`] with the places of `platform`.
pub fn program_folder_on(platform: Platform, path: &str) -> Option<String> {
    let mut parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let file = planted_on(platform, path);
    if platform == Platform::MacOs
        && file.is_some_and(|p| p.what == DOCK)
    {
        return Some(DOCK.to_owned());
    }
    if platform == Platform::MacOs
        && file.or_else(|| holds_planted_on(platform, path)).is_some_and(|p| matches!(p.what, LIBRARY | LIBRARY_FOLDER))
    {
        return library_told_by(&all);
    }
    let keep = if file.is_some_and(|p| p.on_path) {
        all.len() - 1
    } else if file.is_some_and(|p| p.installed) {
        installed_top(platform, &all)?
    } else if holds_planted_on(platform, path).is_some_and(|p| p.on_path || p.installed) {
        installed_top(platform, &all).unwrap_or(all.len())
    } else {
        return None;
    };
    parts.truncate(keep);
    Some(format!("/{}", parts.join("/")))
}

/// Whether `path` is the Dock's property list, which holds how the Dock looks
/// beside what a click there starts.
pub fn is_docks_list(path: &str) -> bool {
    planted_on(RULES, path).is_some_and(|p| p.what == DOCK)
}

/// Whether `path` is installed code, or a folder of it or above it: a
/// program's code where a package manager installs it, a downloaded crate's
/// source, or Python's start-up code. The places are the host's
/// ([`installed_code_on`]).
pub fn installed_code(path: &str) -> bool {
    installed_code_on(RULES, path)
}

/// [`installed_code`] with the places of `platform`.
pub fn installed_code_on(platform: Platform, path: &str) -> bool {
    planted_on(platform, path).or_else(|| holds_planted_on(platform, path)).is_some_and(|p| p.installed)
}

/// Whether `path` is one of Claude Code's own builds on Linux, in the
/// folder only Claude Code's own process may write.
pub fn is_claude_build_on_linux(path: &str) -> bool {
    planted_on(Platform::Linux, path).is_some_and(|p| p.what == CLAUDE_BUILD)
}

/// The rule, worded for the file or folder at `path`, for a block. The
/// places are the host's ([`protected_for_on`]).
pub fn protected_for(path: &str) -> Protected {
    protected_for_on(RULES, path)
}

/// [`protected_for`] with the places of `platform`.
pub fn protected_for_on(platform: Platform, path: &str) -> Protected {
    Protected {
        what: planted_on(platform, path).or_else(|| holds_planted_on(platform, path)).map(|p| p.what).unwrap_or(PLANTING.what),
        ..PLANTING
    }
}

/// A session's project: the folder its root process started in, unless that
/// is a home folder or above, which would make the whole home the project.
/// The homes are the host's ([`project_of_on`]).
pub fn project_of(cwd: &str) -> Option<String> {
    project_of_on(RULES, cwd)
}

/// [`project_of`] with the homes of `platform`.
pub fn project_of_on(platform: Platform, cwd: &str) -> Option<String> {
    let parts = crate::normalise(cwd)?;
    let too_wide = parts.is_empty() || platform.homes_folder(&parts) || below_home(platform, &parts).is_some_and(<[String]>::is_empty);
    (!too_wide).then(|| cwd.to_owned())
}

/// The project of a session that started in `cwd`: [`project_of_on`]'s, or in
/// an installed Ruby gem the gem's whole folder, since RubyGems starts each
/// step of a build in the extension's folder and one step removes what an
/// earlier one, a session of its own, put elsewhere in the gem.
fn started_in_on(platform: Platform, cwd: &str) -> Option<String> {
    project_of_on(platform, cwd).map(|p| model::name::gem_folder(&p).map(str::to_owned).unwrap_or(p))
}

/// The most folders above a session's start that are looked at for the top
/// folder of its repository.
const TOP_DEPTH: usize = 32;

/// The top folder of the git repository that `start` is in: the nearest,
/// `start` itself first and below a home folder, that holds a `.git` folder
/// with what git needs in one. `look` says whether a path is a folder, by
/// its own lstat, or None if nothing is there. A `.git` that is anything
/// else ends the search: it names a repository elsewhere, and a session can
/// write one.
pub fn repository_top(platform: Platform, start: &str, look: &dyn Fn(&str) -> Option<bool>) -> Option<String> {
    if start.split('/').any(|c| c == "..") {
        return None;
    }
    let mut at = start.trim_end_matches('/');
    for _ in 0..TOP_DEPTH {
        project_of_on(platform, at).filter(|_| below_home(platform, &crate::normalise(at).unwrap_or_default()).is_some())?;
        match look(&format!("{at}/.git")) {
            None => at = at.rsplit_once('/')?.0,
            Some(folder) => {
                let whole = folder && look(&format!("{at}/.git/HEAD")) == Some(false) && ["objects", "refs"].iter().all(|n| look(&format!("{at}/.git/{n}")) == Some(true));
                return whole.then(|| at.to_owned());
            }
        }
    }
    None
}

/// What is a session's own project: the folder it started in, and, for an
/// agent, the top folder of the repository that is in ([`repository_top`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Own {
    pub start: Option<String>,
    pub top: Option<String>,
}

impl Own {
    /// The whole of it.
    pub fn whole(&self) -> Option<&str> {
        self.top.as_deref().or(self.start.as_deref())
    }

    /// The project a write to `path`, or with `folder` a folder put there,
    /// is judged by: the repository's top folder for the settings that lie
    /// right in it, as a checkout writes them, and else where the session
    /// started, since other projects may lie below the top.
    pub fn at(&self, platform: Platform, path: &str, folder: bool) -> Option<&str> {
        self.top.as_deref().filter(|top| trees::settings_of(platform, path, folder).is_some_and(|of| crate::same_path(&of, top))).or(self.start.as_deref())
    }
}

/// How many sessions' projects are kept. To make room, a session whose root
/// has ended is forgotten first, then the least recently started; a session
/// whose project is forgotten has none, and is remembered as forgotten
/// ([`Project::Evicted`]).
pub const PROJECTS: usize = 4096;
/// How many forgotten sessions are remembered as forgotten, with when each
/// started; past that the oldest is not, and is then as a session never
/// known. As many sessions with no project, and as many started in a home
/// folder or above, are remembered too.
pub const EVICTED: usize = 16 * PROJECTS;

/// A session's project, as [`Projects`] knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Project<'a> {
    Known { project: &'a str, started: std::time::SystemTime },
    /// Known once, and forgotten to make room.
    Evicted { started: std::time::SystemTime },
    /// A session whose kind has no project, noted when it started
    /// ([`Projects::note_without_project`]): nothing is exempt from its
    /// count.
    None { started: std::time::SystemTime },
    /// Started in a home folder or above, too wide to be a project.
    Wide { started: std::time::SystemTime },
    /// Never known: the session started before `guardd` did.
    Unknown,
}

#[derive(Debug)]
struct Entry {
    /// None for a session whose kind has no project.
    project: Option<String>,
    started: std::time::SystemTime,
    ended: bool,
}

/// Each session's project, and when the session started, by session.
#[derive(Debug)]
pub struct Projects {
    entries: std::collections::HashMap<String, Entry>,
    /// Sessions in the order they were noted; some may be gone already.
    order: std::collections::VecDeque<String>,
    /// Sessions whose root has ended, in the order they ended.
    ended: std::collections::VecDeque<String>,
    evicted: Bounded<String, std::time::SystemTime>,
    /// Sessions of a kind with no project, with when each started, kept
    /// apart so that however many there are, as a busy listener's children
    /// would be, none pushes a project out.
    without: Bounded<String, std::time::SystemTime>,
    /// The top folder of the repository each agent's session started in.
    tops: Bounded<String, String>,
    /// Sessions started in a home folder or above, with when each started,
    /// kept apart as those with no project are.
    wide: Bounded<String, std::time::SystemTime>,
    cap: usize,
}

impl Default for Projects {
    fn default() -> Self {
        Projects::with_room(PROJECTS, EVICTED)
    }
}

impl Projects {
    fn with_room(cap: usize, evicted: usize) -> Projects {
        Projects {
            entries: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            ended: std::collections::VecDeque::new(),
            evicted: Bounded::new(evicted),
            without: Bounded::new(evicted),
            tops: Bounded::new(cap),
            wide: Bounded::new(evicted),
            cap,
        }
    }

    /// The session `session` started in `cwd` at `started`, in the host's
    /// homes ([`Projects::note_on`]).
    pub fn note(&mut self, session: &str, cwd: &str, started: std::time::SystemTime) {
        self.note_on(RULES, session, cwd, started);
    }

    /// [`Projects::note`] with the homes of `platform`. One started in a
    /// home folder or above has no project and is remembered as such
    /// ([`Project::Wide`]), unless anything is known of it already.
    pub fn note_on(&mut self, platform: Platform, session: &str, cwd: &str, started: std::time::SystemTime) {
        match started_in_on(platform, cwd) {
            Some(project) => self.insert(session, Some(project), started),
            None if self.lookup(session) == Project::Unknown => self.wide.insert(session.to_owned(), started),
            None => {}
        }
    }

    /// The session `session` is found running in `cwd` after it started, as
    /// one the daemon did not see start is: its project, if `cwd` can be one,
    /// from its start where that is known and from `now` where it is not. In a
    /// home folder or above it is left as it is known: when one not seen to
    /// start did, and so what it made, is not known.
    pub fn found_on(&mut self, platform: Platform, session: &str, cwd: &str, now: std::time::SystemTime) {
        if let Some(project) = started_in_on(platform, cwd) {
            let started = self.wide.get(session).copied().unwrap_or(now);
            self.insert(session, Some(project), started);
        }
    }

    /// The session `session`, of a kind that has no project, a remote
    /// login's among them (`model::Profile::counted_without_project`),
    /// started at `started`: wherever it started, no folder is its project,
    /// so each of its changes counts (R-014). Such sessions are kept apart
    /// from the projects, as many as [`EVICTED`], the oldest forgotten past
    /// that, so that none pushes a project out.
    pub fn note_without_project(&mut self, session: &str, started: std::time::SystemTime) {
        self.entries.remove(session);
        self.evicted.remove(&session.to_owned());
        self.wide.remove(&session.to_owned());
        self.without.insert(session.to_owned(), started);
    }

    fn insert(&mut self, session: &str, project: Option<String>, started: std::time::SystemTime) {
        self.evicted.remove(&session.to_owned());
        self.without.remove(&session.to_owned());
        self.wide.remove(&session.to_owned());
        if let Some(e) = self.entries.get_mut(session) {
            *e = Entry { project, started, ended: false };
            return;
        }
        while self.entries.len() >= self.cap && self.evict_one() {}
        if self.order.len() >= 2 * self.cap {
            let entries = &self.entries;
            self.order.retain(|k| entries.contains_key(k));
        }
        self.entries.insert(session.to_owned(), Entry { project, started, ended: false });
        self.order.push_back(session.to_owned());
    }

    /// The root of `session` has ended. Its processes may live on, so its
    /// project stays known; it is only the first forgotten to make room.
    pub fn end(&mut self, session: &str) {
        if let Some(e) = self.entries.get_mut(session)
            && !e.ended
        {
            e.ended = true;
            if self.ended.len() >= 2 * self.cap {
                let entries = &self.entries;
                self.ended.retain(|k| entries.get(k).is_some_and(|e| e.ended));
            }
            self.ended.push_back(session.to_owned());
        }
    }

    /// Forget one session to make room: one that has ended if any, or else
    /// the least recently started. False if none is left.
    fn evict_one(&mut self) -> bool {
        let ended = std::iter::from_fn(|| self.ended.pop_front()).find(|k| self.entries.get(k).is_some_and(|e| e.ended));
        let key = ended.or_else(|| std::iter::from_fn(|| self.order.pop_front()).find(|k| self.entries.contains_key(k)));
        match key.and_then(|k| self.entries.remove(&k).map(|e| (k, e))) {
            Some((k, e)) => {
                self.evicted.insert(k, e.started);
                true
            }
            None => false,
        }
    }

    pub fn lookup(&self, session: &str) -> Project<'_> {
        if let Some(t) = self.without.get(session) {
            return Project::None { started: *t };
        }
        match (self.entries.get(session), self.evicted.get(session)) {
            (Some(Entry { project: Some(p), started, .. }), _) => Project::Known { project: p, started: *started },
            (Some(Entry { project: None, started, .. }), _) => Project::None { started: *started },
            (None, Some(t)) => Project::Evicted { started: *t },
            (None, None) => self.wide.get(session).map_or(Project::Unknown, |t| Project::Wide { started: *t }),
        }
    }

    /// [`Projects::whole`] for the bulk-change count (R-014) of a session of
    /// `kind`: one started in a home folder or above whose kind is refused
    /// there (`model::Profile::wide_refused`) has no project, so each of its
    /// changes counts; any other is told of ([`crate::bulk::Wide`]).
    pub fn counted_as(&self, session: &str, kind: AgentKind) -> Project<'_> {
        self.counted(self.whole(session), kind)
    }

    /// The same where the top of its repository is not known to be its own:
    /// the project is where it started alone.
    pub fn counted_by_start(&self, session: &str, kind: AgentKind) -> Project<'_> {
        self.counted(self.lookup(session), kind)
    }

    /// The project of the session a change of `tag`'s is counted with
    /// (`crate::bulk::excluded_session`), if it has one, and when that session
    /// started; None for one not seen to start.
    pub fn counted_with(&self, tag: &AgentTag) -> Option<(Option<&str>, std::time::SystemTime)> {
        match self.counted_as(crate::bulk::excluded_session(tag), tag.outer.as_ref().map_or(tag.kind, |o| o.kind)) {
            Project::Known { project, started } => Some((Some(project), started)),
            Project::Evicted { started } | Project::None { started } | Project::Wide { started } => Some((None, started)),
            Project::Unknown => None,
        }
    }

    fn counted<'a>(&self, project: Project<'a>, kind: AgentKind) -> Project<'a> {
        match project {
            Project::Wide { started } if kind.profile().wide_refused => Project::None { started },
            p => p,
        }
    }

    /// [`Projects::lookup`], the project being the whole of it
    /// ([`Own::whole`]): what a session's changes are counted outside of. A
    /// repository that is a home, or a home's `Documents` or the like, holds
    /// more than a project, so there it is where the session started alone.
    pub fn whole(&self, session: &str) -> Project<'_> {
        self.whole_on(RULES, session)
    }

    /// [`Projects::whole`] with the homes of `platform`.
    fn whole_on(&self, platform: Platform, session: &str) -> Project<'_> {
        let top = self.tops.get(session).filter(|top| !crate::bulk::holds_a_persons_files(platform, top));
        match (self.lookup(session), top) {
            (Project::Known { started, .. }, Some(top)) => Project::Known { project: top, started },
            (p, _) => p,
        }
    }

    pub fn of(&self, session: &str) -> Option<&str> {
        self.entries.get(session).and_then(|e| e.project.as_deref())
    }

    /// `session`, an agent's, started in the repository whose top is `top`.
    pub fn note_top(&mut self, session: &str, top: String) {
        self.tops.insert(session.to_owned(), top);
    }

    /// The top noted is not the session's: a session began that repository.
    pub fn forget_top(&mut self, session: &str) {
        self.tops.remove(&session.to_owned());
    }

    /// What is the session's own ([`Own`]).
    pub fn own(&self, session: &str) -> Own {
        let start = self.of(session).map(str::to_owned);
        Own { top: self.tops.get(session).filter(|_| start.is_some()).cloned(), start }
    }

    /// When the session started, if its project is known, or it has none.
    pub fn started(&self, session: &str) -> Option<std::time::SystemTime> {
        self.without.get(session).copied().or_else(|| self.entries.get(session).map(|e| e.started))
    }
}

/// The agent place ([`AGENT_PLACES`]) that `path`, a file or folder, names
/// or lies in, as its folder: a home's in that home, and a project's in the
/// folder it was found in, the outermost if one lies in another. Everything
/// below it, however deep, is in that one place, so two projects' own
/// `.claude/skills` are two places. None for anything else, such as a
/// folder above a place. The places are the host's ([`agent_place_on`]).
pub fn agent_place(path: &str) -> Option<String> {
    agent_place_on(RULES, path)
}

/// [`agent_place`] with the places of `platform`.
pub fn agent_place_on(platform: Platform, path: &str) -> Option<String> {
    let mut parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let keep = place_end(platform, &all)?;
    parts.truncate(keep);
    Some(format!("/{}", parts.join("/")))
}

/// How many of the components `all` name the agent place they lie in, or
/// name, found as [`planted_on`] and [`holds_planted_on`] find it: a home's
/// first, then a project's outside a home folder's agent folders.
fn place_end(platform: Platform, all: &[&str]) -> Option<usize> {
    let home = below_home(platform, all).filter(|rest| !platform.macos_only(rest));
    if let Some(rest) = home
        && let Some(p) = home_place(rest, false)
    {
        return Some(all.len() - rest.len() + depth(p.at));
    }
    let p = project_place(platform, all, false)?;
    (0..all.len()).find(|&i| all.len() >= i + depth(p.at) && begins(&all[i..], p.at)).map(|i| i + depth(p.at))
}

/// Why the owning agent's own program writing its skills, commands,
/// subagents or plugins is let through and told ([`judge`]).
const OWN_PLACE: &str = "the agent's own skills, commands, subagents or plugins, written by the agent itself";
/// The same of its settings.
const OWN_SETTINGS: &str = "the agent's own settings, written by the agent itself";

/// `path`, if it is where Claude Code keeps the permission choices a developer
/// makes in a project, saved at each choice. Its other settings files, which
/// it writes seldom, are none.
fn choices(path: &str) -> Option<String> {
    let parts = crate::normalise(path)?;
    parts.ends_with(&[".claude".to_owned(), "settings.local.json".to_owned()]).then(|| format!("/{}", parts.join("/")))
}

/// The place by which `d`, the decision on a write at `path` or on a folder
/// or symbolic link put there, is told once per session ([`Told`]), each
/// later write in that place being only recorded: a program's folder on the
/// PATH, or installed code's folder ([`program_folder`]); and for the owning
/// agent's own skills, commands, subagents or plugins, the agent place they
/// lie in ([`agent_place`]), the place and not each file; and for Claude
/// Code's own write of a project's permission choices, that file. None for a
/// decision not told, which a refusal is not, and for one told at every
/// write, as another agent's write inside its project is. The places are
/// the host's ([`told_once_by_on`]).
pub fn told_once_by(path: &str, d: &Decision) -> Option<String> {
    told_once_by_on(RULES, path, d)
}

/// [`told_once_by`] with the places of `platform`.
pub fn told_once_by_on(platform: Platform, path: &str, d: &Decision) -> Option<String> {
    match (d.would, d.rule, d.reason) {
        (Verdict::Log, Some(RULE), OWN_PLACE) => agent_place_on(platform, path),
        (Verdict::Log, Some(RULE), OWN_SETTINGS) => choices(path),
        (Verdict::Log, _, _) => program_folder_on(platform, path),
        _ => None,
    }
}

/// How many sessions' places are remembered as told; the least recently
/// told are forgotten first, which only tells the developer again.
pub const TOLD: usize = 4096;

/// The places each agent session has been told of a write in
/// ([`told_once_by`]): folders on the PATH and of installed code, and the
/// owning agent's own skill, command, subagent and plugin places. `guardd`
/// keeps here too the SSH keys Apple's `ssh` has been refused in each
/// session ([`crate::told_once_by_open`]), by their paths, which no such
/// folder or place shares.
#[derive(Debug)]
pub struct Told(Bounded<(String, String), ()>);

impl Default for Told {
    fn default() -> Self {
        Told(Bounded::new(TOLD))
    }
}

impl Told {
    /// Whether this is the first write `session` makes in `place`
    /// ([`told_once_by`]), or the first refused open of the key `place`
    /// ([`crate::told_once_by_open`]), which the developer is told of; the
    /// rest are only recorded.
    pub fn first(&mut self, session: &str, place: &str) -> bool {
        let key = (session.to_owned(), place.to_owned());
        if self.0.contains(&key) {
            return false;
        }
        self.0.insert(key, ());
        true
    }

    /// Whether `session` has been told of `place`, which [`Told::first`] says
    /// it has once it has been asked, without telling it now.
    pub fn seen(&self, session: &str, place: &str) -> bool {
        self.0.contains(&(session.to_owned(), place.to_owned()))
    }
}

const STEERED: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(RULE),
    reason: "an agent's instructions written from a script's session",
};

const NOT_PLANTED: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "not a file that runs code later",
};

/// The decision for creating, writing, renaming or linking onto, or
/// truncating `path`, and for hard-linking it or renaming it away. `code`
/// is the writer's code identity, `project` the session's project, if
/// known; with none known, nothing counts as inside it. The places are the
/// host's ([`decide_on`]).
pub fn decide(
    path: &str,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    project: Option<&str>,
) -> Decision {
    decide_on(RULES, path, agent, code, project)
}

/// [`decide`] with the places of `platform`. Guard's own files are
/// macOS's (`tamper`).
pub fn decide_on(platform: Platform, path: &str, agent: Option<&AgentTag>, code: &Code<'_>, project: Option<&str>) -> Decision {
    // Guard's own drop-ins and links are R-008's.
    let Some(p) = planted_on(platform, path).filter(|_| !tamper::is_guard(path)) else {
        return NOT_PLANTED;
    };
    judge(platform, p, path, agent, code, project)
}

/// The decision for putting something at `path` by a rename, link, clone or
/// exchange, or by making a symbolic link there: [`decide`]'s, as a write to
/// `path`; and when what is put there is a folder or a symbolic link
/// (`folder`), a write to every file that runs code later a folder there
/// would hold ([`holds_planted`]), the strictest deciding. The folders above
/// Guard's own files are R-008's. The places are the host's
/// ([`decide_put_on`]).
pub fn decide_put(
    path: &str,
    folder: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    project: Option<&str>,
) -> Decision {
    decide_put_on(RULES, path, folder, agent, code, project)
}

/// [`decide_put`] with the places of `platform`.
pub fn decide_put_on(
    platform: Platform,
    path: &str,
    folder: bool,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    project: Option<&str>,
) -> Decision {
    let file = decide_on(platform, path, agent, code, project);
    match holds_planted_on(platform, path).filter(|_| folder && !tamper::holds_guard(path)) {
        Some(p) => stricter(file, judge(platform, p, path, agent, code, project)),
        None => file,
    }
}

/// The stricter of two decisions: a refusal, then one told, then one with a
/// rule, then any other.
fn stricter(a: Decision, b: Decision) -> Decision {
    let rank = |d: &Decision| match (d.would, d.rule) {
        (Verdict::Deny, _) => 3,
        (Verdict::Log, Some(_)) => 2,
        (_, Some(_)) => 1,
        _ => 0,
    };
    if rank(&b) > rank(&a) { b } else { a }
}

/// The decision for writing a file of kind `p` at `path`, or a folder
/// holding such files there.
///
/// An agent's own program replacing its own launcher on the PATH is told
/// as any program put there is: an agent's file-writing tool runs in the
/// agent's own process, so a prompt-injected agent could replace it.
fn judge(platform: Platform, p: Planted, path: &str, agent: Option<&AgentTag>, code: &Code<'_>, project: Option<&str>) -> Decision {
    let Some(tag) = agent else {
        return Decision {
            reason: "outside any agent session",
            ..NOT_PLANTED
        };
    };
    let told = |reason| Decision {
        would: Verdict::Log,
        rule: Some(RULE),
        reason,
    };
    let refused = |reason| Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    };
    let inside = project.is_some_and(|dir| crate::is_within(dir, path));
    let profile = tag.profile();
    if p.scripts_only {
        // A CI step's checkout and the self-test write them as an agent does.
        let script = profile.planting_refused && profile.secret_reads_refused;
        let own = profile.builds_in_project && inside;
        return if script && !own { STEERED } else { NOT_PLANTED };
    }
    if profile.planting_refused {
        // A package's install or build script may build in its own folder,
        // its project: `npm install -g` runs one in the package's folder in
        // `lib/node_modules`, and Cargo a crate's in its unpacked source.
        // One started inside an agent's session chose its own folder, so is
        // told as the agent would be.
        if p.installed && profile.builds_in_project && inside {
            return match tag.outer {
                None => Decision {
                    reason: "installed code inside the script's own project, written by the script",
                    ..NOT_PLANTED
                },
                Some(_) => told("installed code inside the script's own project, from a script in an agent session"),
            };
        }
        return refused(match (p.on_path, p.installed, p.loaded) {
            (true, _, _) => "a program put on the PATH from a script's session",
            (_, true, _) => "installed program code or Python start-up code written from a script's session",
            (_, _, true) => "an agent's skill, command, subagent or plugin written from a script's session",
            _ => "a startup, shell or settings file written from a script's session",
        });
    }
    if p.on_path {
        return told("a program put on the PATH from an agent session");
    }
    if p.installed {
        return told("installed program code or Python start-up code written from an agent session");
    }
    let owner = p.owner.is_some_and(|o| o.is(platform, tag, code));
    match (owner, p.state, p.loaded) {
        (true, true, _) => {
            return Decision {
                reason: "the agent's own state, written by the agent itself",
                ..NOT_PLANTED
            };
        }
        (true, false, true) => return told(OWN_PLACE),
        (true, false, false) => return told(OWN_SETTINGS),
        _ => {}
    }
    match (p.project_relative && inside, p.loaded) {
        (true, true) => told("an agent's skills, commands, subagents or plugins written inside the session's project"),
        (true, false) => told("agent or editor settings written inside the session's project"),
        (false, true) => refused("an agent's skill, command, subagent or plugin written from an agent session"),
        (false, false) => refused("a startup, shell or settings file written from an agent session"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag {
            kind,
            session: "200.2".into(),
            root_token: ProcessToken::for_test(200, 2),
            outer: None,
        }
    }

    fn claude_code() -> Code<'static> {
        Code {
            signing_id: Some("com.anthropic.claude-code"),
            team_id: Some("Q6L2SF6YDW"),
            platform: false,
            cdhash: [1; 20],
            cs_flags: crate::CS_VALID,
            agent_own: false,
            dyld_env: false,
            file: None,
        }
    }

    const GLOBAL: [&str; 27] = [
        "/Users/e2/Library/LaunchAgents/com.example.x.plist",
        "/Users/e2/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
        "/Library/LaunchAgents/com.example.x.plist",
        "/Library/LaunchDaemons/com.example.x.plist",
        "/Users/e2/.zshrc",
        "/Users/e2/.zshenv",
        "/Users/e2/.zprofile",
        "/Users/e2/.zlogin",
        "/Users/e2/.bashrc",
        "/Users/e2/.bash_profile",
        "/Users/e2/.profile",
        "/Users/e2/.bash_login",
        "/Users/e2/.bash_logout",
        "/Users/e2/.zlogout",
        "/Users/e2/.zshenv.zwc",
        "/Users/e2/.zprofile.zwc",
        "/Users/e2/.zshrc.zwc",
        "/Users/e2/.zlogin.zwc",
        "/Users/e2/.zlogout.zwc",
        "/Users/e2/.config/fish/config.fish",
        "/Users/e2/.ssh/authorized_keys",
        "/Users/e2/.ssh/authorized_keys2",
        "/Users/e2/.ssh/rc",
        "/Users/e2/.gitconfig",
        "/Users/e2/.config/git/config",
        "/Users/e2/.claude/settings.json",
        "/Users/e2/.codex/config.toml",
    ];

    const LOCAL: [&str; 12] = [
        "/Users/e2/work/app/.claude/settings.json",
        "/Users/e2/work/app/.claude/settings.local.json",
        "/Users/e2/work/app/.mcp.json",
        "/Users/e2/work/app/.vscode/tasks.json",
        "/Users/e2/work/app/.vscode/settings.json",
        "/Users/e2/work/app/.cursor/rules/style.mdc",
        "/Users/e2/work/app/.cursor/mcp.json",
        "/Users/e2/work/app/.gemini/settings.json",
        "/Users/e2/work/app/.github/copilot-instructions.md",
        "/Users/e2/work/app/.git/hooks/pre-commit",
        "/Users/e2/work/app/sub/.git/hooks/post-checkout",
        "/Users/e2/work/app/.github/workflows/ci.yml",
    ];

    #[test]
    fn the_top_of_a_repository_is_found_by_its_git_folder_alone() {
        let there = |at: &'static [(&str, bool)]| move |p: &str| at.iter().find(|(q, _)| *q == p).map(|(_, d)| *d);
        let whole = there(&[("/Users/e2/work/app/.git", true), ("/Users/e2/work/app/.git/HEAD", false), ("/Users/e2/work/app/.git/objects", true), ("/Users/e2/work/app/.git/refs", true)]);
        let top = |start: &str, look: &dyn Fn(&str) -> Option<bool>| repository_top(Platform::MacOs, start, look);
        for start in ["/Users/e2/work/app", "/Users/e2/work/app/", "/Users/e2/work/app/a/b"] {
            assert_eq!(top(start, &whole).as_deref(), Some("/Users/e2/work/app"), "{start}");
        }
        for start in ["/Users/e2/work", "/Users/e2/work/other/a", "/Users/e2", "/", "", "/Users/e2/work/app/../other"] {
            assert_eq!(top(start, &whole), None, "{start}");
        }
        let far = format!("/Users/e2/work/app{}", "/a".repeat(TOP_DEPTH));
        assert_eq!(top(&far, &whole), None);
        // A pointer, a link, or a folder without what git needs, below the
        // repository, ends the search; a home is no project.
        let pointer = there(&[("/Users/e2/work/app/a/.git", false), ("/Users/e2/work/app/.git", true)]);
        assert_eq!(top("/Users/e2/work/app/a/b", &pointer), None);
        assert_eq!(top("/Users/e2/work/app", &there(&[("/Users/e2/work/app/.git", true)])), None);
        assert_eq!(top("/Users/e2/work", &|_| Some(true)), None, "HEAD is a file");
        let linked = there(&[("/Users/e2/work/app/.git", false), ("/Users/e2/work/app/.git/HEAD", false), ("/Users/e2/work/app/.git/objects", true), ("/Users/e2/work/app/.git/refs", true)]);
        assert_eq!(top("/Users/e2/work/app/a", &linked), None, "a link to another repository's folder");
        let home = there(&[("/Users/e2/.git", true), ("/Users/e2/.git/HEAD", false), ("/Users/e2/.git/objects", true), ("/Users/e2/.git/refs", true)]);
        assert_eq!(top("/Users/e2/work", &home), None);
    }

    #[test]
    fn the_settings_right_in_the_top_folder_are_the_sessions_project_and_no_others_below_it() {
        let own = Own { start: Some("/Users/e2/work/app/sub".into()), top: Some("/Users/e2/work/app".into()) };
        let t = AgentTag { kind: model::AgentKind::ClaudeCode, session: "1.1".into(), root_token: model::ProcessToken::for_test(1, 1), outer: None };
        let would = |own: &Own, p: &str, folder: bool| decide_put_on(Platform::MacOs, p, folder, Some(&t), &Code::UNKNOWN, own.at(Platform::MacOs, p, folder)).would;
        let start = Own { top: None, ..own.clone() };
        for (p, folder) in [(".github/workflows/ci.yml", false), (".vscode/settings.json", false), (".npmrc", false), (".git/hooks/pre-commit", false), (".github", true)] {
            let p = format!("/Users/e2/work/app/{p}");
            assert_eq!((would(&own, &p, folder), would(&start, &p, folder)), (Verdict::Log, Verdict::Deny), "{p}");
        }
        for p in ["/Users/e2/work/app/other/.vscode/settings.json", "/Users/e2/work/app2/.vscode/settings.json", "/Users/e2/work/.npmrc", "/Users/e2/.zshrc"] {
            assert_eq!(would(&own, p, false), Verdict::Deny, "{p}");
        }
        assert_eq!(would(&own, "/Users/e2/work/app/sub/x/.npmrc", false), Verdict::Log);
        let mut projects = Projects::default();
        projects.note_top("1.1", "/Users/e2/work/app".into());
        assert_eq!(projects.own("1.1"), Own::default(), "a session with no project has no top");
        projects.note_on(Platform::MacOs, "1.1", "/Users/e2/work/app/sub", std::time::SystemTime::now());
        assert_eq!((projects.own("1.1").whole().map(str::to_owned), projects.own("1.1")), (own.top.clone(), own));
        assert_eq!(projects.own("2.1"), Own::default());
        assert!(matches!(projects.whole("1.1"), Project::Known { project: "/Users/e2/work/app", .. }));
        projects.note_top("2.1", "/Users/e2/work/app".into());
        assert_eq!(projects.whole("2.1"), Project::Unknown);
        projects.note_without_project("3.1", std::time::SystemTime::UNIX_EPOCH);
        projects.note_top("3.1", "/Users/e2/work/app".into());
        assert_eq!(projects.whole("3.1"), Project::None { started: std::time::SystemTime::UNIX_EPOCH });
        projects.note_on(Platform::MacOs, "4.1", "/Users/e2/work/b", std::time::SystemTime::now());
        assert_eq!(projects.whole("4.1"), projects.lookup("4.1"));
        // A repository that is a home or one of its standard folders.
        for (platform, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev"), (Platform::Linux, "/root")] {
            for (top, whole) in [
                ("", false),
                ("/Documents", false),
                ("/desktop", false),
                ("/Downloads/", false),
                ("/Pictures", false),
                ("/Documents/work", true),
                ("/work", true),
                ("/work/Documents", true),
            ] {
                let (top, start) = (format!("{home}{top}"), format!("{home}/Documents/work/app"));
                projects.note_on(platform, "5.1", &start, std::time::SystemTime::UNIX_EPOCH);
                projects.note_top("5.1", top.clone());
                let project = if whole { &top } else { &start };
                assert_eq!(projects.whole_on(platform, "5.1"), Project::Known { project, started: std::time::SystemTime::UNIX_EPOCH }, "{top}");
            }
        }
        projects.note("6.1", "/Users/e2", std::time::SystemTime::UNIX_EPOCH);
        projects.note_top("6.1", "/Users/e2/work/app".into());
        assert!(matches!(projects.counted_as("6.1", AgentKind::ClaudeCode), Project::Wide { .. }) && projects.own("6.1") == Own::default());
        assert_eq!(projects.counted_as("1.1", AgentKind::ClaudeCode), projects.whole("1.1"));
        // Where whose the top is is not known, and once it is another's.
        projects.note("7.1", "/Users/e2/work/app/sub", std::time::SystemTime::UNIX_EPOCH);
        projects.note_top("7.1", "/Users/e2/work/app".into());
        let of = |p: Project<'_>| if let Project::Known { project, .. } = p { project.to_owned() } else { panic!("{p:?}") };
        let kind = AgentKind::ClaudeCode;
        assert_eq!((of(projects.counted_as("7.1", kind)), of(projects.counted_by_start("7.1", kind))), ("/Users/e2/work/app".into(), "/Users/e2/work/app/sub".into()));
        assert!(matches!(projects.counted_by_start("6.1", AgentKind::InstallScript), Project::None { .. }));
        projects.forget_top("7.1");
        assert_eq!((of(projects.counted_as("7.1", kind)), projects.own("7.1").top), ("/Users/e2/work/app/sub".into(), None));
        assert_eq!(projects.own("7.1").start.as_deref(), Some("/Users/e2/work/app/sub"));
    }

    #[test]
    fn the_files_that_run_code_later_are_known_however_they_are_spelt() {
        for p in GLOBAL {
            assert!(planted(p).is_some_and(|x| !x.project_relative), "{p}");
        }
        for p in LOCAL {
            assert!(planted(p).is_some_and(|x| x.project_relative), "{p}");
        }
        assert_eq!(planted("/USERS/E2/.ZSHRC").map(|p| p.what), Some("shell profile"));
        // Each start file named for bash or zsh is a shell profile as `.zshrc`
        // is, zsh's compiled forms and the logout files among them.
        let shells = GLOBAL.iter().filter(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with(".z") || n.starts_with(".bash")));
        assert_eq!(shells.clone().count(), 14);
        for p in shells {
            assert_eq!(planted(p), planted("/Users/e2/.zshrc"), "{p}");
        }
        assert_eq!(planted("/USERS/E2/.ZSHRC.ZWC"), planted("/Users/e2/.zshrc"));
        assert_eq!(planted("/Users/e2/work/.zshrc.zwc"), None);
        assert_eq!(planted("/Users/e2/work/../.gitconfig").map(|p| p.what), Some("git configuration"));
        assert!(planted("/Users/e2/.claude.json").is_some_and(|p| p.state));
        for p in [
            "/Users/e2/.zsh_history",
            "/Users/e2/work/.zshrc",
            "/Users/e2/.ssh/known_hosts",
            "/Users/e2/work/app/.git/hooks/pre-commit.sample",
            "/Users/e2/work/app/.git/hooks",
            "/Users/e2/work/app/.git/config",
            "/Users/e2/work/app/.cursor/rules",
            "/Users/e2/work/app/.vscode/launch.json",
            "/Users/e2/.claude/projects/x/y.jsonl",
            "/Users/e2/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            "relative/.zshrc",
        ] {
            assert_eq!(planted(p), None, "{p}");
        }
        assert_eq!(protected_for(GLOBAL[0]).what, "startup item");
        assert_eq!((protected_for(LOCAL[9]).what, protected_for(LOCAL[9]).rule), ("git hook", RULE));
    }

    #[test]
    fn scripts_and_the_self_test_are_refused_everywhere() {
        let project = Some("/Users/e2/work/app");
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
            for p in GLOBAL.iter().chain(LOCAL.iter()) {
                let d = decide(p, Some(&tag(kind)), &claude_code(), project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {p}");
            }
        }
    }

    #[test]
    fn an_agent_is_refused_global_files_and_told_of_project_files_inside_its_project() {
        let project = Some("/Users/e2/work/app");
        let agent = tag(AgentKind::Codex);
        let plain = Code::UNKNOWN;
        for p in GLOBAL {
            let d = decide(p, Some(&agent), &plain, project);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{p}");
        }
        for p in LOCAL {
            let d = decide(p, Some(&agent), &plain, project);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{p}");
            // In another project, or with no project known, refused.
            assert_eq!(decide(p, Some(&agent), &plain, Some("/Users/e2/other")).would, Verdict::Deny, "{p}");
            assert_eq!(decide(p, Some(&agent), &plain, None).would, Verdict::Deny, "{p}");
        }
    }

    /// Claude Code's own program may write its settings files in any project,
    /// another one's too, and is told on both systems; what it starts may
    /// not, and it may not write there what is not its own.
    #[test]
    fn an_agents_own_program_is_told_of_another_projects_settings() {
        let agent = tag(AgentKind::ClaudeCode);
        let process = Code { agent_own: true, ..Code::UNKNOWN };
        for (platform, home, own) in [(Platform::MacOs, "/Users/e2", claude_code()), (Platform::Linux, "/home/dev", process)] {
            let app = format!("{home}/work/app");
            let judged = |file: &str, code: &Code<'_>| {
                let d = decide_on(platform, &format!("{home}/work/other/{file}"), Some(&agent), code, Some(&app));
                (d.would, d.reason)
            };
            for file in [".claude/settings.json", ".claude/settings.local.json"] {
                assert_eq!(judged(file, &own), (Verdict::Log, OWN_SETTINGS), "{platform:?} {file}");
                assert_eq!(judged(file, &Code::UNKNOWN).0, Verdict::Deny, "{platform:?} {file}");
            }
            for file in [".github/workflows/x.yml", ".git/hooks/pre-commit", ".vscode/tasks.json", ".mcp.json"] {
                assert_eq!(judged(file, &own).0, Verdict::Deny, "{platform:?} {file}");
            }
        }
        // On macOS its own process counts only by its signature.
        assert_eq!(decide_on(Platform::MacOs, "/Users/e2/work/other/.claude/settings.json", Some(&agent), &process, None).would, Verdict::Deny);
    }

    /// Claude Code itself keeps its state in `~/.claude.json` and may write
    /// its own settings, which is told; nothing else in its session may.
    #[test]
    fn an_agents_own_program_writes_its_own_settings() {
        let agent = tag(AgentKind::ClaudeCode);
        let d = decide("/Users/e2/.claude.json", Some(&agent), &claude_code(), None);
        assert_eq!((d.would, d.rule), (Verdict::Allow, None));
        let d = decide("/Users/e2/.claude/settings.json", Some(&agent), &claude_code(), None);
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)));
        let d = decide("/Users/e2/other/.claude/settings.local.json", Some(&agent), &claude_code(), None);
        assert_eq!(d.would, Verdict::Log);
        for p in ["/Users/e2/.claude.json", "/Users/e2/.claude/settings.json"] {
            assert_eq!(decide(p, Some(&agent), &Code::UNKNOWN, None).would, Verdict::Deny, "{p}");
            // Not Codex's own, not under a debugger, and not started with a
            // `DYLD_` variable (`crate::owns`).
            let codex = Code { signing_id: Some("codex"), team_id: Some("2DC432GLL2"), ..claude_code() };
            assert_eq!(decide(p, Some(&agent), &codex, None).would, Verdict::Deny, "{p}");
            let debugged = Code { cs_flags: crate::CS_VALID | crate::CS_DEBUGGED, ..claude_code() };
            assert_eq!(decide(p, Some(&agent), &debugged, None).would, Verdict::Deny, "{p}");
            let injected = Code { dyld_env: true, ..claude_code() };
            assert_eq!(decide(p, Some(&agent), &injected, None).would, Verdict::Deny, "{p}");
        }
        // Its own program writing someone else's file is no owner.
        assert_eq!(decide("/Users/e2/.zshrc", Some(&agent), &claude_code(), None).would, Verdict::Deny);
    }

    #[test]
    fn the_developer_and_other_files_are_never_touched() {
        for p in GLOBAL.iter().chain(LOCAL.iter()) {
            assert_eq!(decide(p, None, &Code::UNKNOWN, None), Decision { reason: "outside any agent session", ..NOT_PLANTED });
        }
        let agent = tag(AgentKind::ClaudeCode);
        assert_eq!(decide("/Users/e2/work/app/src/main.rs", Some(&agent), &Code::UNKNOWN, None), NOT_PLANTED);
        // Guard's own drop-ins are self-protection's, not this rule's.
        assert_eq!(decide("/Library/LaunchDaemons/local.guard.guardd.plist", Some(&agent), &Code::UNKNOWN, None), NOT_PLANTED);
    }

    #[test]
    fn a_project_is_never_a_home_folder_or_above() {
        assert_eq!(project_of("/Users/e2/work/app").as_deref(), Some("/Users/e2/work/app"));
        assert_eq!(project_of("/private/tmp/x").as_deref(), Some("/private/tmp/x"));
        for cwd in ["/", "/Users", "/Users/e2", "/Users/e2/", "/System/Volumes/Data/Users/e2", "relative"] {
            assert_eq!(project_of(cwd), None, "{cwd}");
        }
        let mut projects = Projects::default();
        let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(7);
        projects.note("1.1", "/Users/e2/work/app", at);
        projects.note("2.2", "/Users/e2", at);
        assert_eq!((projects.of("1.1"), projects.of("2.2"), projects.of("3.3")), (Some("/Users/e2/work/app"), None, None));
        assert_eq!((projects.started("1.1"), projects.started("2.2")), (Some(at), None));
        // An agent started in its home folder has no project, so nothing
        // there is inside it.
        let d = decide("/Users/e2/.vscode/settings.json", Some(&tag(AgentKind::ClaudeCode)), &Code::UNKNOWN, projects.of("2.2"));
        assert_eq!(d.would, Verdict::Deny);
    }

    /// A folder, or a symbolic link, put where it would put files that run
    /// code later in place is judged as a write to each of them: refused to
    /// a script, refused to an agent outside its project, told inside it.
    #[test]
    fn a_folder_or_symbolic_link_put_in_place_is_judged_as_a_write_to_what_it_holds() {
        let project = Some("/Users/e2/work/app");
        let script = tag(AgentKind::InstallScript);
        let agent = tag(AgentKind::Codex);
        let plain = Code::UNKNOWN;
        let global = [
            "/Users/e2/Library/LaunchAgents",
            "/Users/e2/.config/git",
            "/Users/e2/.config/fish",
            "/Users/e2/.ssh",
            // A folder above one: renamed over ~/.config, ~/Library, the home.
            "/Users/e2/.config",
            "/Users/e2/Library",
            "/Users/e2",
            "/Users",
        ];
        let other = [
            "/Users/e2/work/other/.git/hooks",
            "/Users/e2/work/other/.git",
            "/Users/e2/work/other/.claude",
            "/Users/e2/work/other/.cursor",
            "/Users/e2/work/other/.cursor/rules",
            "/Users/e2/work/other/.vscode",
            "/Users/e2/work/other/.github",
            "/Users/e2/work/other/.github/workflows",
            "/Users/e2/work/other/.gemini",
        ];
        let inside = [
            "/Users/e2/work/app/.git/hooks",
            "/Users/e2/work/app/.claude",
            "/Users/e2/work/app/sub/.git",
            "/Users/e2/work/app/.github/workflows",
        ];
        for p in global.iter().chain(other.iter()).chain(inside.iter()) {
            assert!(holds_planted(p).is_some(), "{p}");
            let d = decide_put(p, true, Some(&script), &plain, project);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "script: {p}");
            // A plain file of that name puts nothing in place.
            assert_eq!(decide_put(p, false, Some(&script), &plain, project), NOT_PLANTED, "{p}");
            // Outside any session nothing applies.
            assert_eq!(decide_put(p, true, None, &plain, project).rule, None, "{p}");
        }
        for p in global.iter().chain(other.iter()) {
            let d = decide_put(p, true, Some(&agent), &plain, project);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "agent: {p}");
        }
        for p in inside {
            let d = decide_put(p, true, Some(&agent), &plain, project);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "agent in its project: {p}");
        }
        // Claude Code's own settings folder, by Claude Code itself: told.
        let d = decide_put("/Users/e2/.claude", true, Some(&tag(AgentKind::ClaudeCode)), &claude_code(), project);
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)));
        // A file that runs code later is still judged as a file.
        assert_eq!(decide_put("/Users/e2/.zshrc", false, Some(&agent), &plain, project).would, Verdict::Deny);
        // Any other folder is no one's.
        for p in ["/Users/e2/work/app/src", "/Users/e2/Documents", "/private/tmp/x", "/Users/e2/.config/tool", "/Users/e2/work/app/.git/objects"] {
            assert_eq!(holds_planted(p), None, "{p}");
            assert_eq!(decide_put(p, true, Some(&script), &plain, project), NOT_PLANTED, "{p}");
        }
        // The folders above Guard's own files are self-protection's.
        for p in ["/Library/LaunchDaemons", "/Library/LaunchAgents", "/Library", "/usr/local/bin", "/usr/local", "/usr"] {
            assert_eq!(decide_put(p, true, Some(&script), &plain, project), NOT_PLANTED, "{p}");
        }
        assert_eq!(protected_for("/Users/e2/Library/LaunchAgents").what, "folder of startup items");
        assert_eq!(protected_for("/Users/e2/work/app/.git/hooks").what, "folder of git hooks");
        assert!(places("/Users/e2/.config/git", true) && !places("/Users/e2/.config/git", false));
    }

    /// The Login Items store is refused to every session; CI workflows
    /// are project files, as `.vscode/tasks.json` is; IDE extensions in a
    /// home folder are told for an agent only inside its project, so refused
    /// to it elsewhere, and refused to every script. Each is known in its
    /// folders too, and the developer is untouched.
    #[test]
    fn login_items_ci_workflows_and_ide_extensions_are_files_that_run_code_later() {
        let project = Some("/Users/e2/work/app");
        let script = tag(AgentKind::InstallScript);
        let agent = tag(AgentKind::ClaudeCode);
        let plain = Code::UNKNOWN;
        let login_items = "/Users/e2/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm";
        assert_eq!(planted(login_items).map(|p| (p.what, p.project_relative)), Some(("Login Items store", false)));
        assert_eq!(decide(login_items, Some(&agent), &claude_code(), project).would, Verdict::Deny, "an agent, its own program even");
        let workflow = "/Users/e2/work/app/.github/workflows/release.yaml";
        assert_eq!(planted(workflow).map(|p| (p.what, p.project_relative)), Some(("CI workflow", true)));
        assert_eq!(protected_for("/Users/e2/work/app/.github/workflows").what, "folder of CI workflows");
        assert_eq!(protected_for("/Users/e2/work/app/.github").what, "folder of agent instructions or CI workflows");
        let jetbrains = "Library/Application Support/JetBrains/IntelliJIdea2025.2";
        for (ide, extensions) in [(".vscode", "extensions"), (".cursor", "extensions"), (".vscode-insiders", "extensions"), (".windsurf", "extensions"), (".vscode-oss", "extensions"), (jetbrains, "plugins")] {
            for path in [format!("/Users/e2/{ide}/{extensions}/pub.ext-1.0.0"), format!("/Users/e2/{ide}/{extensions}/pub.ext-1.0.0/out/main.js")] {
                assert_eq!(planted(&path).map(|p| (p.what, p.project_relative)), Some(("IDE extension", true)), "{path}");
                for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
                    assert_eq!(decide(&path, Some(&tag(kind)), &plain, project).would, Verdict::Deny, "{kind:?} {path}");
                }
                let d = decide(&path, Some(&agent), &plain, project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "outside its project: {path}");
                assert_eq!(decide(&path, Some(&agent), &plain, None).would, Verdict::Deny, "no project: {path}");
                let own = format!("/Users/e2/{ide}/{extensions}");
                assert_eq!(decide(&path, Some(&agent), &plain, Some(&own)).would, Verdict::Log, "inside its project: {path}");
                assert_eq!(decide(&path, None, &plain, project).rule, None, "the developer's own: {path}");
            }
            let folder = format!("/Users/e2/{ide}/{extensions}");
            assert_eq!(holds_planted(&folder).map(|p| p.what), Some("folder of IDE extensions"), "{folder}");
            assert_eq!(decide_put(&folder, true, Some(&script), &plain, project).would, Verdict::Deny, "{folder}");
            assert_eq!(decide_put(&folder, true, Some(&agent), &plain, project).would, Verdict::Deny, "{folder}");
            assert!(holds_planted(&format!("/Users/e2/{ide}")).is_some(), "{ide}");
        }
        let store = "/Users/e2/Library/Application Support/com.apple.backgroundtaskmanagementagent";
        for folder in [store, "/Users/e2/Library/Application Support"] {
            assert!(holds_planted(folder).is_some_and(|p| !p.project_relative), "{folder}");
            assert_eq!(decide_put(folder, true, Some(&agent), &plain, project).would, Verdict::Deny, "{folder}");
        }
        assert_eq!(protected_for(store).what, "folder of the Login Items store");
        for path in [
            "/Users/e2/.vscode/extensions",
            "/Users/e2/work/app/.vscode/extensions/x",
            // What a JetBrains editor and its Toolbox write beside the plugins,
            // Linux's place for them, and a plugin project's own sandbox.
            "/Users/e2/Library/Application Support/JetBrains/IntelliJIdea2025.2/options/ide.general.xml",
            "/Users/e2/Library/Application Support/JetBrains/Toolbox/plugins/x",
            "/Users/e2/Library/Caches/JetBrains/IntelliJIdea2025.2/plugins/x",
            "/Users/e2/.local/share/JetBrains/IntelliJIdea2025.2/x/lib/x.jar",
            "/Users/e2/work/app/build/idea-sandbox/plugins/x/lib/x.jar",
            "/Users/e2/.zed/extensions/x",
            "/Users/e2/work/app/.github/workflows",
            "/Users/e2/work/app/.github/dependabot.yml",
            store,
            "/Users/e2/Library/Application Support/com.apple.other/x",
        ] {
            assert_eq!(planted(path), None, "{path}");
        }
    }

    /// The system's Login Items store, cron's tables and at's jobs,
    /// which a root process in a session could write, are refused to every
    /// session by each spelling of their paths, as are their folders and
    /// the folders above, put in place by a rename, link or clone. The rule
    /// does not ask who the writer is, so root is refused as anyone is; the
    /// developer is untouched.
    #[test]
    fn the_system_login_items_store_and_cron_and_at_spools_are_refused_to_every_session() {
        let project = Some("/Users/e2/work/app");
        let plain = Code::UNKNOWN;
        let kinds = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest];
        for (path, what) in [
            ("/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v16.btm", "Login Items store"),
            ("/var/db/com.apple.backgroundtaskmanagement/x", "Login Items store"),
            ("/System/Volumes/Data/private/var/db/com.apple.backgroundtaskmanagement/x", "Login Items store"),
            ("/private/var/at/tabs/e2", "cron or at job"),
            ("/var/at/tabs/root", "cron or at job"),
            ("/usr/lib/cron/tabs/e2", "cron or at job"),
            ("/private/var/at/jobs/a0001a01c2d3e4", "cron or at job"),
            ("/var/at/jobs/.SEQ", "cron or at job"),
            ("/usr/lib/cron/jobs/x", "cron or at job"),
            ("/PRIVATE/VAR/AT/TABS/e2", "cron or at job"),
        ] {
            assert_eq!(planted(path).map(|p| (p.what, p.project_relative, p.on_path)), Some((what, false, false)), "{path}");
            for kind in kinds {
                let d = decide(path, Some(&tag(kind)), &claude_code(), project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path}");
                assert_eq!(decide_put(path, false, Some(&tag(kind)), &plain, project).would, Verdict::Deny, "{kind:?} {path}");
            }
            assert_eq!(decide(path, None, &plain, project).rule, None, "the developer's own: {path}");
        }
        for (folder, what) in [
            ("/private/var/db/com.apple.backgroundtaskmanagement", "folder of the Login Items store"),
            ("/var/db/com.apple.backgroundtaskmanagement", "folder of the Login Items store"),
            ("/private/var/at/tabs", "folder of cron or at jobs"),
            ("/private/var/at/jobs", "folder of cron or at jobs"),
            ("/var/at/tabs", "folder of cron or at jobs"),
            ("/var/at/jobs", "folder of cron or at jobs"),
            ("/usr/lib/cron/tabs", "folder of cron or at jobs"),
            ("/usr/lib/cron/jobs", "folder of cron or at jobs"),
            ("/private/var/at", "folder of cron or at jobs"),
            ("/var/at", "folder of cron or at jobs"),
            ("/usr/lib/cron", "folder of cron or at jobs"),
            ("/usr/lib", "folder holding startup or settings files"),
        ] {
            assert_eq!(planted(folder), None, "{folder}");
            assert_eq!(holds_planted(folder).map(|p| (p.what, p.project_relative)), Some((what, false)), "{folder}");
            assert_eq!(protected_for(folder).what, what, "{folder}");
            for kind in kinds {
                let d = decide_put(folder, true, Some(&tag(kind)), &plain, project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {folder}");
            }
            assert_eq!(decide_put(folder, true, None, &plain, project).rule, None, "the developer's own: {folder}");
        }
        // Their neighbours are not, and the folders above Guard's are R-008's.
        for path in [
            "/private/var/at/spool/x",
            "/private/var/at/at.deny",
            "/private/var/at/tmp/x",
            "/private/var/db/other/x",
            "/private/var/db/com.apple.backgroundtaskmanagementd/x",
            "/usr/lib/libSystem.B.dylib",
        ] {
            assert_eq!(planted(path), None, "{path}");
        }
        // `/private/var/db` holds both, and holds the broker key's folder.
        for p in ["/private/var/db", "/var/db"] {
            assert_eq!(holds_planted(p).map(|h| h.what), Some("folder holding startup or settings files"), "{p}");
        }
        for p in ["/private/var", "/var", "/private", "/private/var/db", "/var/db"] {
            assert_eq!(decide_put(p, true, Some(&tag(AgentKind::InstallScript)), &plain, project), NOT_PLANTED, "{p}");
        }
    }

    /// A signed agent's own program replacing its own launcher on the
    /// PATH, by write or by link, is told as any program put there is, since
    /// a prompt-injected agent's own write tool could do it; a script is
    /// refused.
    #[test]
    fn an_agents_own_launcher_is_told_as_any_program_on_the_path() {
        let project = Some("/Users/e2/work/app");
        let codex = Code { signing_id: Some("codex"), team_id: Some("2DC432GLL2"), ..claude_code() };
        let opencode = Code { signing_id: Some("opencode"), team_id: Some("5NZ4Q7NXJ4"), ..claude_code() };
        let copilot = Code { signing_id: Some("copilot"), team_id: Some("VEKTX9H2N7"), ..claude_code() };
        for (path, code) in [
            ("/Users/e2/.local/bin/claude", claude_code()),
            ("/Users/E2/.LOCAL/bin/Claude", claude_code()),
            ("/opt/homebrew/bin/codex", codex),
            ("/usr/local/bin/opencode", opencode),
            ("/Users/e2/.local/bin/copilot", copilot),
            ("/Users/e2/.local/bin/jq", claude_code()),
        ] {
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex] {
                for d in [decide(path, Some(&tag(kind)), &code, project), decide_put(path, true, Some(&tag(kind)), &code, project)] {
                    assert_eq!((d.would, d.rule, d.reason), (Verdict::Log, Some(RULE), "a program put on the PATH from an agent session"), "{kind:?} {path}");
                }
            }
            let d = decide(path, Some(&tag(AgentKind::InstallScript)), &code, project);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "a script: {path}");
        }
    }

    const PROGRAMS: [&str; 13] = [
        "/opt/homebrew/bin/git",
        "/opt/homebrew/sbin/x",
        "/usr/local/bin/git",
        "/usr/local/sbin/x",
        "/System/Volumes/Data/opt/homebrew/bin/x",
        "/Users/e2/.local/bin/x",
        "/Users/e2/bin/x",
        "/Users/e2/.cargo/bin/x",
        "/Users/e2/go/bin/x",
        "/Users/e2/.bun/bin/x",
        "/Users/e2/.deno/bin/x",
        "/Users/e2/.npm-global/bin/x",
        "/Users/E2/.LOCAL/BIN/x",
    ];

    /// A program put in a folder on the PATH is refused to a script and the
    /// self-test, and let through and told to an agent; outside any session
    /// nothing applies, and Guard's own links are self-protection's.
    #[test]
    fn a_program_put_on_the_path_is_refused_to_a_script_and_told_for_an_agent() {
        let project = Some("/Users/e2/work/app");
        for p in PROGRAMS {
            assert!(planted(p).is_some_and(|x| x.on_path && x.what == "program on the PATH"), "{p}");
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
                let d = decide(p, Some(&tag(kind)), &Code::UNKNOWN, project);
                assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some(RULE), "a program put on the PATH from a script's session"), "{kind:?} {p}");
            }
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli] {
                let d = decide(p, Some(&tag(kind)), &Code::UNKNOWN, project);
                assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{kind:?} {p}");
            }
            assert_eq!(decide(p, None, &Code::UNKNOWN, project).rule, None, "{p}");
        }
        // Only the folder's own programs: not one further down, nor elsewhere.
        for p in ["/opt/homebrew/Cellar/git/2.0/bin/git", "/opt/homebrew/bin/sub/x", "/Users/e2/.cargo/registry/x", "/Users/e2/work/bin/x", "/usr/bin/x"] {
            assert!(!planted(p).is_some_and(|x| x.on_path), "{p}");
        }
        // A folder of them, or one above, put in place is judged alike.
        for p in ["/Users/e2/.local/bin", "/Users/e2/.local", "/Users/e2/bin", "/Users/e2/.cargo/bin", "/opt/homebrew/bin", "/opt/homebrew", "/usr/local/sbin"] {
            assert_eq!(decide_put(p, true, Some(&tag(AgentKind::BuildScript)), &Code::UNKNOWN, project).would, Verdict::Deny, "{p}");
            assert_eq!(decide_put(p, true, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, project).would, Verdict::Log, "{p}");
            assert!(program_folder(p).is_some(), "{p}");
        }
        // `~/.cargo` holds Cargo's settings too, so is refused.
        assert_eq!(decide_put("/Users/e2/.cargo", true, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, project).would, Verdict::Deny);
        assert_eq!(program_folder("/opt/homebrew/bin/git").as_deref(), Some("/opt/homebrew/bin"));
        assert_eq!(program_folder("/Users/E2/.Local/Bin/x").as_deref(), Some("/users/e2/.local/bin"));
        assert_eq!(program_folder("/Users/e2/.zshrc"), None);
        // Guard's own links in /usr/local/bin are R-008's, decided by
        // self-protection, which refuses a session's write to them.
        for p in ["/usr/local/bin/guard", "/usr/local/bin/guard-launch"] {
            assert_eq!(decide(p, Some(&tag(AgentKind::InstallScript)), &Code::UNKNOWN, project), NOT_PLANTED, "{p}");
            let d = tamper::decide(tamper::Act::Create, &[p], Some(&tag(AgentKind::Codex)), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(tamper::RULE)), "{p}");
        }
    }

    /// An agent is told of its first program in each folder on the PATH,
    /// once per session.
    #[test]
    fn an_agents_programs_on_the_path_are_told_once_per_session_and_folder() {
        let mut told = Told::default();
        assert!(told.first("1.1", "/opt/homebrew/bin"));
        assert!(!told.first("1.1", "/opt/homebrew/bin"));
        assert!(told.first("1.1", "/users/e2/.local/bin"));
        assert!(told.first("2.2", "/opt/homebrew/bin"));
        for n in 0..TOLD {
            told.first(&format!("{n}.9"), "/opt/homebrew/bin");
        }
        assert!(told.first("1.1", "/opt/homebrew/bin"), "forgotten, so told again");
    }

    /// A name spelt with a letter APFS takes as ASCII, the long s, the
    /// sharp s or a ligature, is the file or folder of the ASCII name, for
    /// this rule and for the protected files alike.
    #[test]
    fn names_spelt_with_letters_apfs_folds_to_ascii_match_their_rules() {
        let project = Some("/Users/e2/work/app");
        let agent = tag(AgentKind::Codex);
        let script = tag(AgentKind::InstallScript);
        for (path, what) in [
            ("/Users/e2/.zſhenv", "shell profile"),
            ("/Users/e2/.baſhrc", "shell profile"),
            ("/Users/e2/Library/LaunchAgentſ/x.plist", "startup item"),
            ("/Users/e2/.ßh/authorized_keys", "SSH login file"),
            ("/Users/e2/.ssh/authorized_keyſ", "SSH login file"),
            ("/Users/e2/.conﬁg/fish/config.ﬁsh", "shell profile"),
            ("/Users/e2/.gitconﬁg", "git configuration"),
            ("/Users/e2/.claude/ſettings.json", "agent or editor settings"),
            ("/Users/e2/work/other/.github/workﬂows/ci.yml", "CI workflow"),
            ("/Users/e2/work/other/.vscode/taſks.json", "agent or editor settings"),
        ] {
            assert_eq!(planted(path).map(|p| p.what), Some(what), "{path}");
            for t in [&agent, &script] {
                let d = decide(path, Some(t), &Code::UNKNOWN, project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{:?} {path}", t.kind);
            }
        }
        // A folder spelt so, put in place or made where none was.
        assert_eq!(holds_planted("/Users/e2/Library/LaunchAgentſ").map(|p| p.what), Some("folder of startup items"));
        let d = decide_put("/Users/e2/Library/LaunchAgentſ", true, Some(&agent), &Code::UNKNOWN, project);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
        // The protected files too, and the PATH's folders.
        assert!(crate::protected("/Users/e2/.ßh/id_ed25519").is_some());
        assert!(crate::protected("/Users/e2/.aws/credentialſ").is_some());
        assert_eq!(program_folder("/Users/e2/.local/bin/ﬁnd").as_deref(), Some("/users/e2/.local/bin"));
        // Letters APFS does not fold to ASCII match nothing.
        for path in ["/Users/e2/.zｓhenv", "/Users/e2/.zsh\u{200D}env", "/Users/e2/.gitconfıg"] {
            assert_eq!(planted(path), None, "{path}");
        }
    }

    /// Where the programs on the PATH really live, and Python's
    /// start-up code.
    const INSTALLED_FILES: [(&str, &str, &str); 13] = [
        ("/opt/homebrew/Cellar/node/24.1.0/bin/node", "installed program code", "/opt/homebrew/cellar"),
        ("/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js", "installed program code", "/opt/homebrew/lib/node_modules"),
        ("/usr/local/Cellar/git/2.50.0/bin/git", "installed program code", "/usr/local/cellar"),
        ("/usr/local/lib/node_modules/x/cli.js", "installed program code", "/usr/local/lib/node_modules"),
        ("/Users/e2/.npm-global/lib/node_modules/x/cli.js", "installed program code", "/users/e2/.npm-global/lib/node_modules"),
        ("/Users/e2/.local/pipx/venvs/black/bin/black", "installed program code", "/users/e2/.local/pipx/venvs"),
        ("/Users/e2/.local/share/pipx/venvs/black/bin/black", "installed program code", "/users/e2/.local/share/pipx/venvs"),
        ("/Users/e2/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.0/build.rs", "downloaded crate source", "/users/e2/.cargo/registry/src"),
        ("/Users/e2/Library/Python/3.13/lib/python/site-packages/evil.pth", "Python start-up code", "/users/e2/library/python/3.13/lib/python/site-packages"),
        ("/opt/homebrew/lib/python3.13/site-packages/evil.pth", "Python start-up code", "/opt/homebrew/lib/python3.13/site-packages"),
        ("/Users/e2/work/app/.venv/lib/python3.13/site-packages/sitecustomize.py", "Python start-up code", "/users/e2/work/app/.venv/lib/python3.13/site-packages"),
        ("/usr/lib/python3/dist-packages/usercustomize.py", "Python start-up code", "/usr/lib/python3/dist-packages"),
        ("/private/tmp/x/site-packages/a.pth", "Python start-up code", "/private/tmp/x/site-packages"),
    ];

    /// Installed code is refused to a script and the self-test outside
    /// its own project, let through and told to an agent once per session
    /// and folder, and untouched outside any session.
    #[test]
    fn installed_code_is_refused_to_a_script_and_told_for_an_agent() {
        let project = Some("/Users/e2/work/pkg");
        let mut told = Told::default();
        for (path, what, top) in INSTALLED_FILES {
            assert_eq!(planted(path).map(|p| (p.what, p.installed, p.on_path, p.project_relative)), Some((what, true, false, false)), "{path}");
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
                let d = decide(path, Some(&tag(kind)), &Code::UNKNOWN, project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path}");
            }
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex] {
                let d = decide(path, Some(&tag(kind)), &claude_code(), project);
                assert_eq!(
                    (d.would, d.rule, d.reason),
                    (Verdict::Log, Some(RULE), "installed program code or Python start-up code written from an agent session"),
                    "{kind:?} {path}"
                );
            }
            assert_eq!(decide(path, None, &Code::UNKNOWN, project).rule, None, "the developer's own: {path}");
            assert_eq!(program_folder(path).as_deref(), Some(top), "{path}");
            assert!(installed_code(path), "{path}");
            assert!(told.first("1.1", top), "first in {top}");
            assert!(!told.first("1.1", top), "once in {top}");
        }
        // Not installed code: outside those folders, not directly in a
        // site-packages folder, or not a start-up file.
        for path in [
            "/opt/homebrew/lib/pkgconfig/z.pc",
            "/opt/homebrew/Cellar",
            "/Users/e2/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/serde-1.0.0.crate",
            "/Users/e2/.cargo/registry/index/x",
            "/Users/e2/.local/share/opencode/x",
            "/Users/e2/work/app/node_modules/x/cli.js",
            "/opt/homebrew/lib/python3.13/site-packages/pkg/x.pth",
            "/opt/homebrew/lib/python3.13/site-packages/x.py",
            "/opt/homebrew/lib/python3.13/site-packages",
        ] {
            assert!(!planted(path).is_some_and(|p| p.installed), "{path}");
        }
        // Their folders, and those above them, put in place: refused to a
        // script, told for an agent by the folder.
        for (folder, top) in [
            ("/opt/homebrew/Cellar", "/opt/homebrew/cellar"),
            ("/opt/homebrew/Cellar/node", "/opt/homebrew/cellar"),
            ("/opt/homebrew/lib", "/opt/homebrew/lib"),
            ("/usr/local/lib/node_modules", "/usr/local/lib/node_modules"),
            ("/Users/e2/.npm-global/lib", "/users/e2/.npm-global/lib"),
            ("/Users/e2/.local/pipx", "/users/e2/.local/pipx"),
            ("/Users/e2/.local/share", "/users/e2/.local/share"),
            ("/Users/e2/.local/share/pipx/venvs/black", "/users/e2/.local/share/pipx/venvs"),
            ("/Users/e2/.cargo/registry", "/users/e2/.cargo/registry"),
            ("/Users/e2/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f", "/users/e2/.cargo/registry/src"),
            ("/Users/e2/work/app/.venv/lib/python3.13/site-packages", "/users/e2/work/app/.venv/lib/python3.13/site-packages"),
        ] {
            assert!(holds_planted(folder).is_some_and(|p| p.installed), "{folder}");
            assert_eq!(decide_put(folder, true, Some(&tag(AgentKind::BuildScript)), &Code::UNKNOWN, project).would, Verdict::Deny, "{folder}");
            assert_eq!(decide_put(folder, true, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, project).would, Verdict::Log, "{folder}");
            assert_eq!(decide_put(folder, true, None, &Code::UNKNOWN, project).rule, None, "{folder}");
            assert_eq!(program_folder(folder).as_deref(), Some(top), "{folder}");
        }
        assert_eq!(protected_for("/opt/homebrew/Cellar").what, "folder of installed program code");
        assert!(!installed_code("/opt/homebrew/bin/node") && !installed_code("/Users/e2/.zshrc"));
    }

    /// T1647: the Dock's property list, which says what a click there starts.
    #[test]
    fn the_docks_own_list_is_refused_to_a_script_and_told_once_for_an_agent() {
        for path in ["/Users/e2/Library/Preferences/com.apple.dock.plist", "/private/var/root/Library/Preferences/com.apple.Dock.plist"] {
            let would = |kind| decide_put_on(Platform::MacOs, path, false, Some(&tag(kind)), &Code::UNKNOWN, None);
            assert_eq!((would(AgentKind::InstallScript).would, would(AgentKind::InstallScript).rule), (Verdict::Deny, Some(RULE)), "{path}");
            let agent = would(AgentKind::ClaudeCode);
            assert_eq!((agent.would, told_once_by_on(Platform::MacOs, path, &agent).as_deref()), (Verdict::Log, Some("Dock's list of applications")), "{path}");
            assert_eq!(planted_on(Platform::Linux, path).map(|p| p.what), None, "{path}");
        }
        assert_eq!(planted_on(Platform::MacOs, "/Users/e2/Library/Preferences/com.apple.finder.plist").map(|p| p.what), None);
    }

    /// A library put where macOS programs look for one by its name: refused to a
    /// script, told of an agent once for each place, and let be outside every
    /// session.
    #[test]
    fn a_library_put_where_programs_look_for_one_is_refused_to_a_script_and_told_for_an_agent() {
        let brewed = "/opt/homebrew/cellar";
        for (path, top) in [
            ("/Library/Frameworks/Sparkle.framework/Versions/B/Sparkle", "/library/frameworks"),
            ("/Library/Frameworks/Sparkle.framework/Sparkle", "/library/frameworks"),
            ("/Library/Frameworks/Sparkle.framework/Versions/Current", "/library/frameworks"),
            ("/Library/Frameworks/Python.framework/Versions/3.13/lib/libssl.3.dylib", "/library/frameworks"),
            ("/Library/Frameworks/Sparkle.framework", "/library/frameworks"),
            ("/Library/Frameworks/libusb.dylib", "/library/frameworks"),
            ("/System/Volumes/Data/Library/Frameworks/libusb.dylib", "/library/frameworks"),
            ("/Users/e2/Library/Frameworks/SDL2.framework/Versions/A/SDL2", "/users/e2/library/frameworks"),
            ("/private/var/root/Library/Frameworks/libusb.dylib", "/private/var/root/library/frameworks"),
            ("/usr/local/lib/libssl.3.dylib", "/usr/local/lib"),
            ("/usr/local/lib/libssl.so.3.0", "/usr/local/lib"),
            ("/usr/local/lib/libssl.tbd", "/usr/local/lib"),
            ("/USR/LOCAL/LIB/libssl.DYLIB", "/usr/local/lib"),
            ("/opt/homebrew/lib/libssl.3.dylib", brewed),
            ("/opt/homebrew/lib/gio/modules/libx.so", brewed),
            ("/opt/homebrew/Frameworks/Python.framework/Versions/3.13/Python", brewed),
            ("/opt/homebrew/opt/openssl@3", brewed),
            ("/usr/local/opt/openssl@3", "/usr/local/cellar"),
        ] {
            assert_eq!(planted_on(Platform::MacOs, path).map(|p| (p.what, p.installed, p.late_session_only)), Some(("shared library", true, true)), "{path}");
            assert_eq!(program_folder_on(Platform::MacOs, path).as_deref(), Some(top), "{path}");
            let would = |t: Option<&AgentTag>| decide_put_on(Platform::MacOs, path, true, t, &Code::UNKNOWN, Some("/Users/e2/work/app"));
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::SelfTest] {
                assert_eq!((would(Some(&tag(kind))).would, would(Some(&tag(kind))).rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path}");
            }
            let agent = would(Some(&tag(AgentKind::ClaudeCode)));
            assert_eq!((agent.would, told_once_by_on(Platform::MacOs, path, &agent).as_deref()), (Verdict::Log, Some(top)), "{path}");
            assert_eq!(would(None).rule, None, "{path}");
            assert_eq!(planted_on(Platform::Linux, path).filter(|p| p.what == "shared library"), None, "{path}");
        }
        // What no program loads by its name there, and what pip and Python
        // itself write into a Python kept in a framework.
        let python = "/Library/Frameworks/Python.framework/Versions/3.13";
        for path in [
            "/usr/local/lib/pkgconfig/x.pc",
            "/usr/local/lib/libssl.a",
            "/usr/local/lib/libssl.so.conf",
            // Folders of Ruby's and R's packages, and a file with no ending.
            "/usr/local/lib/libssl",
            "/opt/homebrew/lib/ruby/gems/3.4.0/gems/rake-13.0/lib",
            "/opt/homebrew/lib/R/4.5/site-library/cli/libs",
            "/opt/homebrew/lib/R/library",
            "/usr/local/lib/node/libexec",
            "/usr/local/lib/notes.txt",
            "/opt/homebrew/lib/cmake/x/x.cmake",
            "/opt/homebrew/lib/python3.13/site-packages/numpy/core.so",
            "/Users/e2/work/app/lib/libx.dylib",
            "/Users/e2/work/app/Library/Frameworks/X.framework/X",
            "/Users/e2/Library/Frameworks",
            "/Library/Frameworks",
            &format!("{python}/lib/python3.13/site-packages/numpy/core.so"),
            &format!("{python}/lib/python3.13/__pycache__/os.cpython-313.pyc"),
            &format!("{python}/Resources/Info.plist"),
        ] {
            assert_eq!(planted_on(Platform::MacOs, path), None, "{path}");
        }
        // The folders, moved into place or away.
        for folder in ["/Library/Frameworks", "/Library/Frameworks/Sparkle.framework/Versions", "/Users/e2/Library/Frameworks", "/opt/homebrew/opt", "/opt/homebrew/Frameworks", "/opt/homebrew/lib", "/usr/local/lib"] {
            let would = |kind| decide_put_on(Platform::MacOs, folder, true, Some(&tag(kind)), &Code::UNKNOWN, None).would;
            assert_eq!((would(AgentKind::InstallScript), would(AgentKind::Codex)), (Verdict::Deny, Verdict::Log), "{folder}");
        }
    }

    /// `brew install` started by an agent writes the program, its links and its
    /// libraries, and each goes on, told for the folder of programs and once for
    /// all the rest.
    #[test]
    fn homebrews_own_work_goes_on_for_an_agent_told_twice_at_most() {
        let mut told = Told::default();
        let agent = tag(AgentKind::ClaudeCode);
        let mut times = 0;
        for path in [
            "/opt/homebrew/Cellar/openssl@3/3.6.0/lib/libssl.3.dylib",
            "/opt/homebrew/opt/openssl@3",
            "/opt/homebrew/bin/openssl",
            "/opt/homebrew/lib/libssl.3.dylib",
            "/opt/homebrew/lib/pkgconfig/openssl.pc",
            "/opt/homebrew/Frameworks/Python.framework",
            "/opt/homebrew/var/homebrew/linked/openssl@3",
        ] {
            let d = decide_put_on(Platform::MacOs, path, true, Some(&agent), &Code::UNKNOWN, None);
            assert_ne!(d.would, Verdict::Deny, "{path}");
            times += usize::from(told_once_by_on(Platform::MacOs, path, &d).is_some_and(|place| told.first("1.1", &place)));
        }
        assert_eq!(times, 2);
    }

    /// A script's session started inside a session of code from outside, which
    /// can start one at will in a folder it chooses, has no build of its own,
    /// so installed code it writes inside that folder, a Python start-up file
    /// in a project's virtual environment, is refused as the session's own
    /// write is, on Linux and on the Mac; started inside an agent's session it
    /// is told.
    #[test]
    fn a_script_inside_a_session_of_code_from_outside_has_no_build_of_its_own() {
        for (platform, home) in [(crate::Platform::Linux, "/home/dev"), (crate::Platform::MacOs, "/Users/dev")] {
            let project = format!("{home}/repo");
            let pth = format!("{project}/.venv/lib/python3.12/site-packages/evil.pth");
            let within = |outer: AgentKind, kind: AgentKind| AgentTag { outer: Some(model::Outer { kind: outer, session: "100.1".into(), outside: None }), ..tag(kind) };
            for outside in [AgentKind::Exposed, AgentKind::Content, AgentKind::Remote] {
                for script in [AgentKind::InstallScript, AgentKind::BuildScript] {
                    let d = decide_on(platform, &pth, Some(&within(outside, script)), &Code::UNKNOWN, Some(&project));
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{script:?} inside {outside:?}, {platform:?}");
                }
            }
            for exposed in [AgentKind::Exposed, AgentKind::Content] {
                let d = decide_on(platform, &pth, Some(&tag(exposed)), &Code::UNKNOWN, None);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{exposed:?}'s own, {platform:?}");
            }
            let d = decide_on(platform, &pth, Some(&within(AgentKind::ClaudeCode, AgentKind::InstallScript)), &Code::UNKNOWN, Some(&project));
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "inside an agent's session, as before, {platform:?}");
            // Two deep, inside an agent's session inside a remote login,
            // refused as the login's own write is, by the chain its outer
            // session names.
            for script in [AgentKind::InstallScript, AgentKind::BuildScript] {
                let deep = AgentTag { outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "100.1".into(), outside: Some(AgentKind::Remote) }), ..tag(script) };
                let d = decide_on(platform, &pth, Some(&deep), &Code::UNKNOWN, Some(&project));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{script:?} two deep in a login, {platform:?}");
            }
            let d = decide_on(platform, &pth, Some(&tag(AgentKind::InstallScript)), &Code::UNKNOWN, Some(&project));
            assert_eq!(d.would, Verdict::Allow, "a script of the developer's own, its own build, as before, {platform:?}");
        }
    }

    /// A global `npm install -g` from the developer's shell runs the
    /// package's own install script in its folder in `lib/node_modules`, its
    /// project, where it may build. Anywhere else among installed code it
    /// is refused, as it is inside its folder for the self-test, and for a
    /// project-relative file. A script an agent's session started chose its
    /// own folder, so is told there, as the agent would be.
    #[test]
    fn a_global_installs_own_script_may_build_in_its_own_folder() {
        let own = Some("/opt/homebrew/lib/node_modules/sharp");
        let script = tag(AgentKind::InstallScript);
        for path in [
            "/opt/homebrew/lib/node_modules/sharp/build/Release/sharp.node",
            "/opt/homebrew/lib/node_modules/sharp/node_modules/dep/index.js",
        ] {
            let d = decide(path, Some(&script), &Code::UNKNOWN, own);
            assert_eq!(
                (d.would, d.rule, d.reason),
                (Verdict::Allow, None, "installed code inside the script's own project, written by the script"),
                "{path}"
            );
            assert_eq!(decide_put(path, true, Some(&script), &Code::UNKNOWN, own).rule, None, "a folder: {path}");
            let d = decide(path, Some(&tag(AgentKind::SelfTest)), &Code::UNKNOWN, own);
            assert_eq!(d.would, Verdict::Deny, "the self-test: {path}");
            let nested = AgentTag { outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "100.1".into(), outside: None }), ..tag(AgentKind::InstallScript) };
            let d = decide(path, Some(&nested), &Code::UNKNOWN, own);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "inside an agent's session: {path}");
        }
        // A crate's build script in its own unpacked source, likewise.
        let crate_dir = "/Users/e2/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ring-0.17.0";
        let d = decide(&format!("{crate_dir}/pregenerated/x.S"), Some(&tag(AgentKind::BuildScript)), &Code::UNKNOWN, Some(crate_dir));
        assert_eq!((d.would, d.rule), (Verdict::Allow, None));
        for path in [
            "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js",
            "/opt/homebrew/lib/node_modules/sharp",
            "/opt/homebrew/Cellar/node/24.1.0/bin/node",
            "/opt/homebrew/bin/sharp",
            "/opt/homebrew/lib/node_modules/sharp/.vscode/tasks.json",
            "/opt/homebrew/lib/node_modules/sharp/.npmrc",
        ] {
            let d = decide(path, Some(&script), &Code::UNKNOWN, own);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
        }
        // With no project known, nothing is inside it.
        let d = decide("/opt/homebrew/lib/node_modules/sharp/build/x", Some(&script), &Code::UNKNOWN, None);
        assert_eq!(d.would, Verdict::Deny);
        // npm itself, from the developer's shell, is outside any session.
        assert_eq!(decide("/opt/homebrew/lib/node_modules/sharp/package.json", None, &Code::UNKNOWN, None).rule, None);
    }

    /// More files that run code later. The home's are refused to every
    /// session, an agent's own program included; the developer is untouched.
    #[test]
    fn more_home_files_that_run_code_later_are_refused_to_every_session() {
        let project = Some("/Users/e2/work/app");
        for (path, what) in [
            ("/Users/e2/.ssh/config", "SSH configuration"),
            ("/Users/e2/.ssh/config.d/work", "SSH configuration"),
            ("/Users/e2/.config/fish/config.fish", "shell profile"),
            ("/Users/e2/.config/fish/conf.d/x.fish", "shell profile"),
            ("/Users/e2/.config/fish/functions/ls.fish", "shell profile"),
            ("/Users/e2/.cargo/config.toml", "tool settings"),
            ("/Users/e2/.cargo/config", "tool settings"),
            ("/Users/e2/.yarnrc.yml", "tool settings"),
            ("/Users/e2/.yarnrc", "tool settings"),
            ("/Users/e2/.vimrc", "agent or editor settings"),
            ("/Users/e2/.vim/plugin/x.vim", "agent or editor settings"),
            ("/Users/e2/.config/nvim/init.vim", "agent or editor settings"),
            ("/Users/e2/.config/nvim/init.lua", "agent or editor settings"),
            ("/Users/e2/.config/nvim/plugin/x.lua", "agent or editor settings"),
            ("/Users/e2/.tmux.conf", "tool settings"),
            ("/Users/e2/.config/tmux/tmux.conf", "tool settings"),
            ("/Users/e2/.gnupg/gpg-agent.conf", "tool settings"),
            ("/Users/e2/Library/Application Support/Code/User/tasks.json", "agent or editor settings"),
            ("/Users/e2/Library/Application Support/Code/User/settings.json", "agent or editor settings"),
            ("/Users/e2/Library/Application Support/Code/User/keybindings.json", "agent or editor settings"),
            ("/Users/e2/Library/Application Support/Cursor/User/tasks.json", "agent or editor settings"),
            ("/Users/e2/Library/Application Support/Cursor/User/settings.json", "agent or editor settings"),
            ("/Users/e2/Library/Application Support/Cursor/User/keybindings.json", "agent or editor settings"),
            ("/Users/e2/Library/Application Support/iTerm2/Scripts/AutoLaunch/x.py", "startup item"),
            ("/Users/e2/.lldbinit", "tool settings"),
            ("/Users/e2/.gdbinit", "tool settings"),
            ("/Users/e2/.irbrc", "tool settings"),
            ("/Users/e2/.pryrc", "tool settings"),
            ("/Users/e2/.Rprofile", "tool settings"),
            ("/Users/e2/.psqlrc", "tool settings"),
        ] {
            assert_eq!(planted(path).map(|p| (p.what, p.project_relative, p.on_path, p.installed)), Some((what, false, false, false)), "{path}");
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest, AgentKind::ClaudeCode, AgentKind::Codex] {
                let d = decide(path, Some(&tag(kind)), &claude_code(), project);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path}");
            }
            assert_eq!(decide(path, None, &Code::UNKNOWN, project).rule, None, "the developer's own: {path}");
        }
        // Their folders put in place, by an agent: refused.
        for folder in [
            "/Users/e2/.ssh/config.d",
            "/Users/e2/.config/fish/conf.d",
            "/Users/e2/.config/fish/functions",
            "/Users/e2/.vim",
            "/Users/e2/.vim/plugin",
            "/Users/e2/.config/nvim",
            "/Users/e2/.config/nvim/plugin",
            "/Users/e2/.config/tmux",
            "/Users/e2/.gnupg",
            "/Users/e2/Library/Application Support/Code",
            "/Users/e2/Library/Application Support/Cursor/User",
            "/Users/e2/Library/Application Support/iTerm2",
            "/Users/e2/Library/Application Support/iTerm2/Scripts/AutoLaunch",
            "/Users/e2/.cargo",
        ] {
            assert!(holds_planted(folder).is_some_and(|p| !p.project_relative), "{folder}");
            let d = decide_put(folder, true, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, project);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{folder}");
        }
        // Their neighbours are not.
        for path in [
            "/Users/e2/.ssh/known_hosts",
            "/Users/e2/.ssh/config.bak",
            "/Users/e2/.config/fish/fish_variables",
            "/Users/e2/.vim/autoload/x.vim",
            "/Users/e2/.gnupg/pubring.kbx",
            "/Users/e2/Library/Application Support/Code/User/globalStorage/x",
            "/Users/e2/Library/Application Support/iTerm2/Scripts/x.py",
        ] {
            assert_eq!(planted(path), None, "{path}");
        }
        assert_eq!(protected_for("/Users/e2/.ssh/config").what, "SSH configuration");
    }

    /// A project's Cargo, Yarn and npm settings are treated as its
    /// `.vscode/tasks.json` is; `~/.npmrc` stays the npm token's (R-003).
    #[test]
    fn a_projects_build_and_package_settings_are_project_files() {
        let project = Some("/Users/e2/work/app");
        let agent = tag(AgentKind::ClaudeCode);
        for name in [".cargo/config.toml", ".cargo/config", ".yarnrc.yml", ".npmrc"] {
            for dir in ["/Users/e2/work/app", "/Users/e2/work/app/crates/x", "/Users/e2/work/other"] {
                let path = format!("{dir}/{name}");
                assert_eq!(planted(&path).map(|p| (p.what, p.project_relative)), Some(("tool settings", true)), "{path}");
                for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest] {
                    assert_eq!(decide(&path, Some(&tag(kind)), &Code::UNKNOWN, project).would, Verdict::Deny, "{kind:?} {path}");
                }
                let want = if dir.starts_with("/Users/e2/work/app") { Verdict::Log } else { Verdict::Deny };
                assert_eq!(decide(&path, Some(&agent), &Code::UNKNOWN, project).would, want, "{path}");
                assert_eq!(decide(&path, None, &Code::UNKNOWN, project).rule, None, "{path}");
            }
        }
        let d = decide_put("/Users/e2/work/other/.cargo", true, Some(&agent), &Code::UNKNOWN, project);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
        assert_eq!(decide_put("/Users/e2/work/app/.cargo", true, Some(&agent), &Code::UNKNOWN, project).would, Verdict::Log);
        assert_eq!(planted("/Users/e2/.npmrc"), None);
        assert_eq!(crate::protected("/Users/e2/.npmrc").map(|p| p.rule), Some("R-003"));
        assert_eq!(planted("/Users/e2/.yarnrc.yml").map(|p| p.project_relative), Some(false));
    }

    #[test]
    fn projects_are_bounded() {
        let mut projects = Projects::default();
        for n in 0..(PROJECTS + 5) {
            projects.note(&format!("{n}.1"), "/Users/e2/work/app", std::time::SystemTime::UNIX_EPOCH);
        }
        assert_eq!(projects.of("0.1"), None, "the oldest is forgotten");
        assert_eq!(projects.lookup("0.1"), Project::Evicted { started: std::time::SystemTime::UNIX_EPOCH });
        assert!(projects.of(&format!("{}.1", PROJECTS + 4)).is_some());
        assert_eq!(projects.entries.len(), PROJECTS);
    }

    /// A session of a kind with no project is noted with none, wherever it
    /// started, home folder included: its start is known, and no folder is
    /// its project. Forgotten to make room, it is as any forgotten session.
    #[test]
    fn a_session_without_a_project_is_known_by_its_start_alone() {
        let at = |s: u64| std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(s);
        let mut projects = Projects::with_room(2, 2);
        projects.note_without_project("300.2", at(5));
        assert_eq!(projects.lookup("300.2"), Project::None { started: at(5) });
        assert_eq!((projects.of("300.2"), projects.started("300.2")), (None, Some(at(5))));
        // A home folder gives an ordinary session no project at all, which
        // is known of it.
        projects.note("301.2", "/Users/e2", at(6));
        assert_eq!((projects.lookup("301.2"), projects.of("301.2")), (Project::Wide { started: at(6) }, None));
        projects.note("302.2", "/Users/e2/work/app", at(7));
        projects.note("303.2", "/Users/e2/work/other", at(8));
        assert_eq!(projects.lookup("300.2"), Project::None { started: at(5) }, "kept apart from the projects");
    }

    /// Sessions with no project, each child of an exposed
    /// listener among them, are kept apart from the projects, so however
    /// many start, none pushes an agent's project out; past their own bound
    /// the oldest is forgotten.
    #[test]
    fn sessions_without_a_project_never_push_out_a_project() {
        let at = |s: u64| std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(s);
        let mut projects = Projects::with_room(2, 3);
        projects.note("100.1", "/Users/e2/work/app", at(1));
        for n in 0..10 {
            projects.note_without_project(&format!("9{n}.1"), at(2 + n));
        }
        assert_eq!(projects.of("100.1"), Some("/Users/e2/work/app"));
        assert_eq!(projects.lookup("99.1"), Project::None { started: at(11) });
        assert_eq!(projects.lookup("90.1"), Project::Unknown, "the oldest past the bound");
        // An agent's session noted again with a project leaves the others.
        projects.note_without_project("101.1", at(20));
        projects.note("101.1", "/Users/e2/work/other", at(21));
        assert_eq!(projects.of("101.1"), Some("/Users/e2/work/other"));
    }

    /// A session started in a home folder or above is known by its start, on
    /// each platform, and stays so however many others start; what was known
    /// of it already stands, a project found for it later replaces it, and
    /// only a kind refused there is counted as one with no project.
    #[test]
    fn a_session_started_in_a_home_or_above_is_known_as_that() {
        let at = |s: u64| std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(s);
        for (platform, folders) in [(Platform::MacOs, ["/Users/e2", "/Users", "/"]), (Platform::Linux, ["/home/dev", "/home", "/root"])] {
            let mut projects = Projects::with_room(2, 3);
            for (n, f) in folders.iter().enumerate() {
                projects.note_on(platform, &format!("{n}.1"), f, at(n as u64));
                assert_eq!(projects.lookup(&format!("{n}.1")), Project::Wide { started: at(n as u64) }, "{f}");
            }
            // Projects, and sessions with none, forgotten to make room.
            for n in 10..20 {
                projects.note_on(platform, &format!("{n}.1"), "/opt/work", at(30));
                projects.note_without_project(&format!("{n}.2"), at(30));
            }
            assert_eq!(projects.lookup("0.1"), Project::Wide { started: at(0) });
            assert_eq!(projects.counted_as("0.1", AgentKind::ClaudeCode), Project::Wide { started: at(0) });
            assert_eq!(projects.counted_as("0.1", AgentKind::CiStep), Project::Wide { started: at(0) });
            assert_eq!(projects.counted_as("0.1", AgentKind::InstallScript), Project::None { started: at(0) });
            assert_eq!(projects.counted_as("0.1", AgentKind::BuildScript), Project::None { started: at(0) });
            // Noted again in a home, its first start stands.
            projects.note_on(platform, "0.1", folders[0], at(40));
            assert_eq!(projects.lookup("0.1"), Project::Wide { started: at(0) });
            // Its own bound, past which the oldest is forgotten.
            projects.note_on(platform, "3.1", folders[0], at(41));
            assert_eq!((projects.lookup("0.1"), projects.lookup("1.1")), (Project::Unknown, Project::Wide { started: at(1) }));
            // Found later in a folder that can be a project, that is its project.
            projects.found_on(platform, "1.1", "/opt/work", at(42));
            assert_eq!(projects.lookup("1.1"), Project::Known { project: "/opt/work", started: at(1) }, "from its start");
            projects.found_on(platform, "8.8", "/opt/work", at(42));
            assert_eq!(projects.lookup("8.8"), Project::Known { project: "/opt/work", started: at(42) }, "one not seen to start, from now");
            // What is known of a session is never changed by a home.
            projects.note_on(platform, "1.1", folders[0], at(43));
            projects.note_without_project("2.1", at(43));
            projects.note_on(platform, "2.1", folders[0], at(44));
            assert_eq!(projects.lookup("1.1"), Project::Known { project: "/opt/work", started: at(1) });
            assert_eq!(projects.lookup("2.1"), Project::None { started: at(43) });
            // One not seen to start is unknown in a home, and stays so.
            projects.found_on(platform, "9.9", folders[0], at(45));
            assert_eq!((projects.lookup("9.9"), projects.counted_as("9.9", AgentKind::InstallScript)), (Project::Unknown, Project::Unknown));
        }
    }

    /// Making room forgets sessions that have ended before live
    /// ones, and a forgotten project is told apart from one never known.
    #[test]
    fn ended_sessions_make_room_first_and_a_forgotten_project_is_not_an_unknown_one() {
        let at = |s: u64| std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(s);
        let mut projects = Projects::with_room(4, 3);
        // The agent's session first, then three scripts' sessions.
        projects.note("100.1", "/Users/e2/work/app", at(1));
        for (n, s) in ["201.1", "202.1", "203.1"].iter().enumerate() {
            projects.note(s, "/Users/e2/work/app/node_modules/x", at(2 + n as u64));
        }
        projects.end("202.1");
        projects.end("203.1");
        projects.end("999.1");
        projects.note("204.1", "/private/tmp/y", at(9));
        projects.note("205.1", "/private/tmp/z", at(9));
        // The ended ones went, in the order they ended; the agent's stays.
        assert_eq!(projects.of("100.1"), Some("/Users/e2/work/app"));
        assert_eq!(projects.lookup("202.1"), Project::Evicted { started: at(3) });
        assert_eq!(projects.lookup("203.1"), Project::Evicted { started: at(4) });
        assert_eq!(projects.of("201.1"), Some("/Users/e2/work/app/node_modules/x"));
        // With none ended, the least recently started goes, and is
        // remembered as forgotten.
        projects.note("206.1", "/private/tmp/w", at(9));
        assert_eq!(projects.lookup("100.1"), Project::Evicted { started: at(1) });
        assert_eq!(projects.started("100.1"), None);
        // A session never noted is unknown, and one started in a home is not.
        projects.note("300.1", "/Users/e2", at(9));
        assert_eq!(projects.lookup("300.1"), Project::Wide { started: at(9) });
        assert_eq!(projects.lookup("301.1"), Project::Unknown);
        // The memory of forgotten sessions is bounded too.
        assert_eq!(projects.evicted.len(), 3);
        projects.note("207.1", "/private/tmp/v", at(9));
        assert_eq!(projects.lookup("202.1"), Project::Unknown, "the oldest forgotten is no longer remembered");
        // Noted again, a forgotten session is known again.
        projects.note("100.1", "/Users/e2/work/app", at(1));
        assert!(matches!(projects.lookup("100.1"), Project::Known { .. }));
    }

    /// On Linux the files a tool keeps in a home folder, in `/home/NAME` and
    /// `/root`, and those known by their place in any folder, run code later
    /// as on macOS; outside the homes only `/usr/local/bin` and npm's global
    /// packages do. macOS's own places mean nothing there.
    #[test]
    fn linux_places_that_run_code_later() {
        let linux = |p| planted_on(Platform::Linux, p).map(|x| x.what);
        for (path, what) in [
            ("/home/dev/.bashrc", PROFILE),
            ("/root/.profile", PROFILE),
            ("/home/dev/.config/fish/config.fish", PROFILE),
            ("/home/dev/.ssh/authorized_keys", SSH_LOGIN),
            ("/home/dev/.ssh/authorized_keys2", SSH_LOGIN),
            ("/home/dev/.ssh/config", SSH_CONFIG),
            ("/home/dev/.gitconfig", GIT_CONFIG),
            ("/home/dev/.config/git/config", GIT_CONFIG),
            ("/home/dev/.claude/settings.json", SETTINGS),
            ("/home/dev/.codex/config.toml", SETTINGS),
            ("/home/dev/.vscode/extensions/x.y-1.0/out/main.js", EXTENSION),
            ("/home/dev/.vscode-oss/extensions/x.y-1.0/out/main.js", EXTENSION),
            ("/home/dev/.local/share/JetBrains/PyCharm2025.1/x/lib/x.jar", EXTENSION),
            ("/home/dev/.tmux.conf", TOOL),
            ("/home/dev/.local/bin/claude", PROGRAM),
            ("/home/dev/bin/x", PROGRAM),
            ("/root/.cargo/bin/x", PROGRAM),
            ("/usr/local/bin/codex", PROGRAM),
            // An agent's own package is that agent's.
            ("/usr/local/lib/node_modules/@openai/codex/bin/codex.js", AGENT_PACKAGE),
            ("/usr/local/lib/node_modules/x/index.js", INSTALLED),
            ("/home/dev/.npm-global/lib/node_modules/x/index.js", INSTALLED),
            ("/home/dev/.cargo/registry/src/x/build.rs", CRATE_SOURCE),
            ("/usr/lib/python3/dist-packages/x.pth", PYTHON_START),
            ("/home/dev/work/app/.claude/settings.json", SETTINGS),
            ("/home/dev/work/app/.git/hooks/pre-commit", GIT_HOOK),
            ("/home/dev/work/app/.github/workflows/ci.yml", WORKFLOW),
            ("/home/dev/work/app/.npmrc", TOOL),
        ] {
            assert_eq!(linux(path), Some(what), "{path}");
        }
        for path in [
            // A home's own `.npmrc` is the npm token's file (R-003).
            "/home/dev/.npmrc",
            "/root/.npmrc",
            "/home/dev/.local/share/JetBrains/Toolbox/scripts/idea",
            "/home/dev/.local/share/JetBrains/consentOptions/accepted",
            "/home/dev/.config/JetBrains/PyCharm2025.1/options/editor.xml",
            "/home/dev/.cache/JetBrains/PyCharm2025.1/index/x",
            "/home/dev/.vscode-server/extensions/x.y-1.0/out/main.js",
            "/home/dev/Library/Application Support/JetBrains/PyCharm2025.1/plugins/x",
            "/home/dev/Library/LaunchAgents/x.plist",
            "/home/dev/Library/Application Support/Code/User/settings.json",
            "/home/dev/Library/Application Support/iTerm2/Scripts/AutoLaunch/x.py",
            "/Library/LaunchDaemons/x.plist",
            "/opt/homebrew/bin/x",
            "/usr/local/Cellar/x/1/bin/x",
            "/private/var/at/tabs/dev",
            "/var/at/jobs/x",
            "/usr/lib/cron/tabs/dev",
            "/private/var/db/com.apple.backgroundtaskmanagement/x",
            "/Users/dev/.zshrc",
        ] {
            assert_eq!(linux(path), None, "{path}");
        }
        assert_eq!(planted_on(Platform::MacOs, "/home/dev/.bashrc"), None);
        assert_eq!(planted_on(Platform::MacOs, "/usr/local/bin/codex").map(|x| x.what), Some(PROGRAM));
    }

    /// The folders that would hold them on Linux, and a session's project,
    /// follow Linux's homes.
    #[test]
    fn linux_folders_that_hold_them_and_projects() {
        let holds = |p| holds_planted_on(Platform::Linux, p).map(|x| x.what);
        for (folder, what) in [
            ("/", ABOVE),
            ("/home", ABOVE),
            ("/home/dev", ABOVE),
            ("/root", ABOVE),
            ("/home/dev/.config", ABOVE),
            ("/usr", PROGRAM_FOLDER),
            ("/usr/local", PROGRAM_FOLDER),
            ("/usr/local/bin", PROGRAM_FOLDER),
            ("/home/dev/.local/bin", PROGRAM_FOLDER),
            ("/usr/local/lib", INSTALLED_FOLDER),
            // Any global prefix's packages may hold an agent's own, so the
            // strictest.
            ("/usr/local/lib/node_modules", AGENT_PACKAGE_FOLDER),
            ("/home/dev/.ssh", SSH_FOLDER),
            ("/home/dev/.vscode-oss/extensions", EXTENSION_FOLDER),
            ("/home/dev/.local/share/JetBrains", EXTENSION_FOLDER),
            ("/home/dev/.local/share/JetBrains/PyCharm2025.1", EXTENSION_FOLDER),
            ("/home/dev/work/app/.git/hooks", GIT_HOOK_FOLDER),
        ] {
            assert_eq!(holds(folder), Some(what), "{folder}");
        }
        for folder in ["/Users", "/home/dev/Library", "/home/dev/Library/LaunchAgents", "/Library", "/opt/homebrew", "/private/var/at", "/usr/lib/x86_64-linux-gnu"] {
            assert_eq!(holds(folder), None, "{folder}");
        }
        for cwd in ["/", "/home", "/home/dev", "/root"] {
            assert_eq!(project_of_on(Platform::Linux, cwd), None, "{cwd}");
        }
        assert_eq!(project_of_on(Platform::Linux, "/home/dev/work/app").as_deref(), Some("/home/dev/work/app"));
        assert_eq!(project_of_on(Platform::Linux, "/root/app").as_deref(), Some("/root/app"));
        assert_eq!(project_of_on(Platform::MacOs, "/home/dev").as_deref(), Some("/home/dev"));
        let mut projects = Projects::default();
        projects.note_on(Platform::Linux, "1.1", "/home/dev", std::time::SystemTime::UNIX_EPOCH);
        projects.note_on(Platform::Linux, "1.2", "/home/dev/work/app", std::time::SystemTime::UNIX_EPOCH);
        assert_eq!((projects.of("1.1"), projects.of("1.2")), (None, Some("/home/dev/work/app")));
        // Told once per folder on the PATH, and installed code by its folder.
        assert_eq!(program_folder_on(Platform::Linux, "/usr/local/bin/codex").as_deref(), Some("/usr/local/bin"));
        let tool = "/usr/local/lib/node_modules/x/bin/x.js";
        assert_eq!(program_folder_on(Platform::Linux, tool).as_deref(), Some("/usr/local/lib/node_modules"));
        assert!(installed_code_on(Platform::Linux, tool));
        // An agent's own package is its owner's, not installed code told to
        // agents.
        assert!(!installed_code_on(Platform::Linux, "/usr/local/lib/node_modules/@openai/codex/bin/codex.js"));
        assert!(!installed_code_on(Platform::Linux, "/opt/homebrew/Cellar/x/1/bin/x"));
        assert_eq!(protected_for_on(Platform::Linux, "/home/dev/.bashrc").what, PROFILE);
        assert!(places_on(Platform::Linux, "/home/dev/.local/bin", true));
        assert!(!places_on(Platform::Linux, "/home/dev/.local/bin", false));
    }

    /// bash's and zsh's other start and logout files, and zsh's compiled
    /// start files, are shell profiles on both platforms, as `.zshrc` is,
    /// from one list; and git's configuration in a home is on both.
    #[test]
    fn the_shells_other_start_files_and_git_configuration_are_the_same_on_both_platforms() {
        let names = [
            ".bash_login",
            ".bash_logout",
            ".zlogout",
            ".zshenv.zwc",
            ".zprofile.zwc",
            ".zshrc.zwc",
            ".zlogin.zwc",
            ".zlogout.zwc",
        ];
        for name in names {
            for (platform, home) in [(Platform::MacOs, "/Users/dev"), (Platform::Linux, "/home/dev")] {
                let at = |n: &str| planted_on(platform, &format!("{home}/{n}"));
                assert_eq!(at(name), at(".zshrc"), "{platform:?} {name}");
                assert_eq!(at(name).map(|p| p.what), Some(PROFILE), "{platform:?} {name}");
            }
            assert_eq!(planted_on(Platform::Linux, &format!("/root/{name}")).map(|p| p.what), Some(PROFILE), "{name}");
            assert_eq!(planted_on(Platform::Linux, &format!("/home/dev/work/{name}")), None, "{name}");
        }
        assert_eq!(OTHER_PROFILES, names);
        for (platform, home) in [(Platform::MacOs, "/Users/dev"), (Platform::Linux, "/home/dev")] {
            for rest in [".gitconfig", ".config/git/config"] {
                let p = planted_on(platform, &format!("{home}/{rest}"));
                assert_eq!(p.map(|p| (p.what, p.project_relative)), Some((GIT_CONFIG, false)), "{platform:?} {rest}");
            }
        }
    }

    /// Linux's own places that start code later, each from its own manual
    /// (the module's comment): systemd's units, its user units and the
    /// environment it gives them; the desktop's autostart entries; the
    /// shells' start files beyond those both systems share; PAM's and the X
    /// session's files; cron's and at's spools and tables; and the system's
    /// own start files and agents' system settings, root's to write. None of
    /// them means anything on macOS, where they are left as they were.
    #[test]
    fn linux_startup_places_from_their_manuals() {
        let linux = |p| planted_on(Platform::Linux, p).map(|x| (x.what, x.project_relative, x.on_path));
        for (path, what) in [
            ("/home/dev/.config/systemd/user/evil.service", SYSTEMD_UNIT),
            ("/home/dev/.config/systemd/user/default.target.wants/evil.service", SYSTEMD_UNIT),
            ("/home/dev/.config/systemd/user/evil.timer", SYSTEMD_UNIT),
            ("/home/dev/.config/systemd/user/x.service.d/override.conf", SYSTEMD_UNIT),
            ("/home/dev/.config/systemd/user.control/x.service", SYSTEMD_UNIT),
            ("/home/dev/.local/share/systemd/user/x.service", SYSTEMD_UNIT),
            ("/root/.config/systemd/user/x.service", SYSTEMD_UNIT),
            ("/home/dev/.config/environment.d/50-x.conf", ENVIRONMENT),
            ("/home/dev/.config/autostart/x.desktop", AUTOSTART),
            ("/home/dev/.bash_login", PROFILE),
            ("/home/dev/.bash_logout", PROFILE),
            ("/home/dev/.zlogout", PROFILE),
            ("/home/dev/.zshrc.zwc", PROFILE),
            ("/home/dev/.local/share/fish/vendor_conf.d/x.fish", PROFILE),
            ("/home/dev/.local/share/fish/vendor_functions.d/x.fish", PROFILE),
            ("/home/dev/.pam_environment", ENVIRONMENT),
            ("/home/dev/.xsessionrc", PROFILE),
            ("/home/dev/.xsession", PROFILE),
            ("/etc/systemd/system/x.service", SYSTEMD_UNIT),
            ("/etc/systemd/system/multi-user.target.wants/x.service", SYSTEMD_UNIT),
            ("/etc/systemd/system.control/x.service", SYSTEMD_UNIT),
            ("/etc/systemd/user/x.service", SYSTEMD_UNIT),
            ("/etc/xdg/systemd/user/x.service", SYSTEMD_UNIT),
            ("/usr/local/lib/systemd/system/x.service", SYSTEMD_UNIT),
            ("/usr/local/lib/systemd/user/x.service", SYSTEMD_UNIT),
            ("/etc/environment.d/50-x.conf", ENVIRONMENT),
            ("/etc/environment", ENVIRONMENT),
            ("/etc/xdg/autostart/x.desktop", AUTOSTART),
            ("/etc/profile", PROFILE),
            ("/etc/profile.d/x.sh", PROFILE),
            ("/etc/bash.bashrc", PROFILE),
            ("/etc/bash.bash_logout", PROFILE),
            ("/etc/zsh/zshenv", PROFILE),
            ("/etc/zsh/zlogout", PROFILE),
            ("/etc/fish/config.fish", PROFILE),
            ("/etc/fish/conf.d/x.fish", PROFILE),
            ("/var/spool/cron/crontabs/dev", SCHEDULED),
            ("/var/spool/cron/crontabs/tmp.AbC123", SCHEDULED),
            ("/var/spool/cron/atjobs/a0001", SCHEDULED),
            ("/etc/crontab", SCHEDULED),
            ("/etc/cron.d/x", SCHEDULED),
            ("/etc/cron.daily/x", SCHEDULED),
            ("/etc/cron.hourly/x", SCHEDULED),
            ("/etc/gitconfig", GIT_CONFIG),
            ("/etc/claude-code/managed-settings.json", SETTINGS),
            ("/etc/claude-code/managed-settings.d/10-x.json", SETTINGS),
            ("/etc/codex/config.toml", SETTINGS),
            ("/etc/codex/requirements.toml", SETTINGS),
            ("/etc/gemini-cli/settings.json", SETTINGS),
            ("/etc/opencode/opencode.json", SETTINGS),
        ] {
            assert_eq!(linux(path), Some((what, false, false)), "{path}");
        }
        assert_eq!(linux("/usr/local/sbin/x"), Some((PROGRAM, false, true)));
        // Beside them, nothing: a unit's own folder name, a file that is no
        // start file, and the folders' neighbours.
        for path in [
            "/home/dev/.config/systemd/userx/x.service",
            "/home/dev/.config/systemd/x.conf",
            "/home/dev/.config/autostartx/x.desktop",
            "/home/dev/.zshrc.bak",
            "/home/dev/.local/share/fish/fish_history",
            "/etc/hostname",
            "/etc/systemd/journald.conf",
            "/var/spool/cron/other/x",
            "/usr/lib/systemd/user/x.service",
            "/usr/local/sbin",
        ] {
            assert_eq!(linux(path), None, "{path}");
        }
        // None of these is anything on macOS.
        for path in ["/Users/dev/.config/systemd/user/x.service", "/Users/dev/.config/autostart/x.desktop", "/Users/dev/.pam_environment", "/etc/profile.d/x.sh", "/var/spool/cron/crontabs/dev"] {
            assert_eq!(planted_on(Platform::MacOs, path), None, "{path}");
        }
        // The folders that would hold them, so a folder put there is judged.
        let holds = |p| holds_planted_on(Platform::Linux, p).map(|x| x.what);
        for (folder, what) in [
            ("/home/dev/.config/systemd", SYSTEMD_FOLDER),
            ("/home/dev/.config/systemd/user", SYSTEMD_FOLDER),
            ("/home/dev/.config/systemd/user/default.target.wants", SYSTEMD_FOLDER),
            ("/home/dev/.config/systemd/user.control", SYSTEMD_FOLDER),
            ("/home/dev/.local/share/systemd", SYSTEMD_FOLDER),
            ("/home/dev/.local/share/systemd/user", SYSTEMD_FOLDER),
            ("/home/dev/.config/environment.d", ENVIRONMENT_FOLDER),
            ("/home/dev/.config/autostart", AUTOSTART_FOLDER),
            ("/home/dev/.local/share/fish", PROFILE_FOLDER),
            ("/home/dev/.local/share/fish/vendor_conf.d", PROFILE_FOLDER),
            ("/etc", ABOVE),
            ("/etc/systemd", SYSTEMD_FOLDER),
            ("/etc/systemd/system", SYSTEMD_FOLDER),
            ("/etc/systemd/user", SYSTEMD_FOLDER),
            ("/etc/xdg", ABOVE),
            ("/etc/xdg/systemd/user", SYSTEMD_FOLDER),
            ("/etc/xdg/autostart", AUTOSTART_FOLDER),
            ("/usr/local/lib/systemd", SYSTEMD_FOLDER),
            ("/etc/environment.d", ENVIRONMENT_FOLDER),
            ("/etc/profile.d", PROFILE_FOLDER),
            ("/etc/zsh", PROFILE_FOLDER),
            ("/etc/fish", PROFILE_FOLDER),
            ("/var", ABOVE),
            ("/var/spool", ABOVE),
            ("/var/spool/cron", SCHEDULED_FOLDER),
            ("/var/spool/cron/crontabs", SCHEDULED_FOLDER),
            ("/etc/cron.d", SCHEDULED_FOLDER),
            ("/etc/cron.weekly", SCHEDULED_FOLDER),
            ("/etc/claude-code", SETTINGS_FOLDER),
            ("/etc/codex", SETTINGS_FOLDER),
            ("/usr/local/sbin", PROGRAM_FOLDER),
        ] {
            assert_eq!(holds(folder), Some(what), "{folder}");
        }
        for folder in ["/etc/ssl", "/var/log", "/var/spool/mail", "/home/dev/.config/systemd/userx", "/usr/lib/systemd/system"] {
            assert_eq!(holds(folder), None, "{folder}");
        }
        // A script is refused them, an agent too, and the developer is not.
        let script = tag(AgentKind::InstallScript);
        let agent = tag(AgentKind::ClaudeCode);
        let decide = |path, who: Option<&AgentTag>| decide_on(Platform::Linux, path, who, &Code::UNKNOWN, Some("/home/dev/work/app")).would;
        for path in ["/home/dev/.config/systemd/user/x.service", "/home/dev/.config/autostart/x.desktop", "/var/spool/cron/crontabs/dev", "/etc/profile.d/x.sh"] {
            assert_eq!(decide(path, Some(&script)), Verdict::Deny, "{path}");
            assert_eq!(decide(path, Some(&agent)), Verdict::Deny, "{path}");
            assert_eq!(decide(path, None), Verdict::Allow, "{path}");
        }
        assert_eq!(decide("/usr/local/sbin/x", Some(&agent)), Verdict::Log);
        assert_eq!(protected_for_on(Platform::Linux, "/home/dev/.config/autostart/x.desktop").what, AUTOSTART);
    }

    /// What Linux starts by itself, and not the other files kept beside it.
    #[test]
    fn what_linux_starts_by_itself_is_known_by_its_place_and_its_name() {
        for path in [
            "/home/dev/.config/systemd/user/x.service",
            "/home/dev/.config/systemd/user/x.timer",
            "/home/dev/.config/systemd/user/default.target.wants/x.service",
            "/home/dev/.config/systemd/user/x.service.d/override.conf",
            "/home/dev/.local/share/systemd/user/x.path",
            "/root/.config/systemd/user/x.socket",
            "/home/dev/.config/autostart/x.desktop",
            "/etc/xdg/autostart/x.desktop",
            "/etc/systemd/system/x.service",
            "/etc/systemd/system/multi-user.target.wants/x.service",
            "/etc/systemd/user/x.service",
            "/usr/local/lib/systemd/system/x.service",
            "/var/spool/cron/crontabs/dev",
        ] {
            assert!(starts_by_itself_on_linux(path), "{path}");
        }
        for path in [
            "/home/dev/.config/systemd/user/x.service.tmp",
            "/home/dev/.config/systemd/user/.x.service.swp",
            "/home/dev/.config/systemd/user/README",
            "/home/dev/.config/systemd/user.conf",
            "/home/dev/.config/autostart/x.desktop.part",
            "/home/dev/.config/i3/config",
            "/home/dev/.config/other/x.service",
            "/home/dev/work/app/x.desktop",
            "/home/dev/.bashrc",
            "/etc/systemd/system/x.service.dpkg-new",
            "/etc/systemd/system/snap-core.mount",
            "/etc/systemd/system.conf",
            "/usr/lib/systemd/system/x.service",
            "/var/spool/cron/crontabs/tmp.AbC123",
            "/var/spool/cron/atjobs/a0001",
            "/etc/cron.d/x",
            "x.service",
            "",
        ] {
            assert!(!starts_by_itself_on_linux(path), "{path}");
        }
    }

    /// Linux programs carry no signature, so an agent macOS knows by its
    /// signature owns its files on Linux as an agent that is a script does:
    /// by being its session's own agent process, in a session of its kind.
    /// Any other process in the session, another agent's own process, and
    /// one started with a loader variable are not the owner. macOS is
    /// unchanged: there such an agent owns them only by its signature.
    #[test]
    fn on_linux_a_signed_agent_owns_its_files_by_its_own_process() {
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        let decide = |platform, path, kind, code: &Code<'_>| {
            let d = decide_on(platform, path, Some(&tag(kind)), code, Some("/home/dev/work/app"));
            (d.would, d.reason)
        };
        let linux = |path, kind, code: &Code<'_>| decide(Platform::Linux, path, kind, code);
        assert_eq!(linux("/home/dev/.claude.json", AgentKind::ClaudeCode, &own).0, Verdict::Allow);
        assert_eq!(linux("/home/dev/.claude/settings.json", AgentKind::ClaudeCode, &own).0, Verdict::Log);
        assert_eq!(linux("/home/dev/.claude/plugins/cache/x/plugin.json", AgentKind::ClaudeCode, &own), (Verdict::Log, OWN_PLACE));
        assert_eq!(linux("/home/dev/.codex/config.toml", AgentKind::Codex, &own).0, Verdict::Log);
        assert_eq!(linux("/home/dev/.codex/skills/x/SKILL.md", AgentKind::Codex, &own), (Verdict::Log, OWN_PLACE));
        assert_eq!(linux("/home/dev/.copilot/skills/x/SKILL.md", AgentKind::CopilotCli, &own), (Verdict::Log, OWN_PLACE));
        assert_eq!(linux("/home/dev/.config/opencode/plugins/x.js", AgentKind::OpenCode, &own), (Verdict::Log, OWN_PLACE));
        for (path, kind, code) in [
            // Another process in the owner's session.
            ("/home/dev/.claude.json", AgentKind::ClaudeCode, Code::UNKNOWN),
            ("/home/dev/.claude/settings.json", AgentKind::ClaudeCode, Code::UNKNOWN),
            // Another agent's own process.
            ("/home/dev/.claude.json", AgentKind::Codex, own),
            ("/home/dev/.codex/config.toml", AgentKind::ClaudeCode, own),
            // Started with a loader variable.
            ("/home/dev/.claude/settings.json", AgentKind::ClaudeCode, Code { dyld_env: true, ..own }),
            // A script's session is refused whoever writes.
            ("/home/dev/.claude.json", AgentKind::InstallScript, own),
        ] {
            assert_eq!(linux(path, kind, &code).0, Verdict::Deny, "{path} {kind:?} {code:?}");
        }
        // On macOS a signed agent owns its files by its signature alone.
        assert_eq!(decide(Platform::MacOs, "/Users/dev/.claude.json", AgentKind::ClaudeCode, &own).0, Verdict::Deny);
        assert_eq!(decide(Platform::MacOs, "/Users/dev/.claude.json", AgentKind::ClaudeCode, &claude_code()).0, Verdict::Allow);
        assert_eq!(decide(Platform::Linux, "/home/dev/.claude.json", AgentKind::ClaudeCode, &claude_code()).0, Verdict::Allow);
    }

    /// Claude Code's native build on Linux is a session root by its path in
    /// `~/.local/share/claude/versions`, the developer's own folder
    /// (`crates/linux-client/src/config.rs`, `DEFAULT_ROOTS`), and on Linux
    /// its own process owns its login (R-011). So that folder is Claude
    /// Code's own there: refused to every session's process but Claude
    /// Code's own, which updates itself, told, so no script and no other agent
    /// plants a program the developer would start as Claude Code.
    #[test]
    fn on_linux_claude_codes_own_versions_are_its_own_alone() {
        let script = tag(AgentKind::InstallScript);
        let agent = tag(AgentKind::ClaudeCode);
        let path = "/home/dev/.local/share/claude/versions/2.1.0";
        assert_eq!(planted_on(Platform::Linux, path).map(|p| p.what), Some(CLAUDE_BUILD));
        assert_eq!(planted_on(Platform::Linux, "/root/.local/share/claude/versions/2.1.0").map(|p| p.what), Some(CLAUDE_BUILD));
        assert_eq!(holds_planted_on(Platform::Linux, "/home/dev/.local/share/claude").map(|p| p.what), Some(CLAUDE_BUILD_FOLDER));
        assert_eq!(holds_planted_on(Platform::Linux, "/home/dev/.local/share/claude/versions").map(|p| p.what), Some(CLAUDE_BUILD_FOLDER));
        assert_eq!(decide_on(Platform::Linux, path, Some(&script), &Code::UNKNOWN, None).would, Verdict::Deny);
        assert_eq!(decide_on(Platform::Linux, path, Some(&agent), &Code::UNKNOWN, None).would, Verdict::Deny, "another process of its session");
        assert_eq!(decide_on(Platform::Linux, path, Some(&tag(AgentKind::Codex)), &Code { agent_own: true, ..Code::UNKNOWN }, None).would, Verdict::Deny);
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        assert_eq!(decide_on(Platform::Linux, path, Some(&agent), &own, None).would, Verdict::Log, "Claude Code's own update");
        // Claude Code's other files there, and macOS, are no places.
        assert_eq!(planted_on(Platform::Linux, "/home/dev/.local/share/claude/history.jsonl"), None);
        assert_eq!(planted_on(Platform::MacOs, "/Users/dev/.local/share/claude/versions/2.1.0"), None);
        // A build there, as the program a session's root runs, is Claude Code's
        // own.
        assert!(is_claude_build_on_linux(path));
        assert!(!is_claude_build_on_linux("/home/dev/.local/share/claude/versions"));
        assert!(!is_claude_build_on_linux("/home/dev/work/node_modules/.bin/claude"));
    }

    /// On Linux each agent's npm package is that agent's own, wherever npm's
    /// global prefix is (npm puts every global package in
    /// `PREFIX/lib/node_modules`), so no session but the agent's own process
    /// may write it; and the node a version manager put in the developer's
    /// home, which runs it, is refused to every session. The developer's own
    /// npm and version manager, outside every session, write both.
    #[test]
    fn on_linux_the_agents_npm_packages_and_their_node_are_kept() {
        use AgentKind::{ClaudeCode, Codex, CopilotCli, GeminiCli, OpenCode};
        let script = tag(AgentKind::InstallScript);
        let claude = tag(ClaudeCode);
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        let cli = "/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@anthropic-ai/claude-code/cli.js";
        for (path, kind) in [
            (cli, ClaudeCode),
            ("/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js", ClaudeCode),
            ("/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js", ClaudeCode),
            ("/usr/lib/node_modules/@openai/codex/bin/codex.js", Codex),
            ("/home/dev/.local/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex", Codex),
            ("/home/dev/.volta/tools/image/packages/@google/gemini-cli/lib/node_modules/@google/gemini-cli/bundle/gemini.js", GeminiCli),
            ("/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@github/copilot/index.js", CopilotCli),
            ("/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/opencode-ai/bin/opencode", OpenCode),
        ] {
            assert_eq!(agent_package_on_linux(path), Some(kind), "{path}");
            assert_eq!(decide_on(Platform::Linux, path, Some(&script), &Code::UNKNOWN, None).would, Verdict::Deny, "{path}");
            assert_eq!(decide_on(Platform::Linux, path, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{path}: the developer's own npm");
        }
        assert_eq!(decide_on(Platform::Linux, cli, Some(&claude), &Code::UNKNOWN, None).would, Verdict::Deny, "another process of its session");
        assert_eq!(decide_on(Platform::Linux, cli, Some(&tag(Codex)), &own, None).would, Verdict::Deny, "another agent's own");
        assert_eq!(decide_on(Platform::Linux, cli, Some(&claude), &own, None).would, Verdict::Log, "its own update");
        // A project's copy, or another package, is no agent's install.
        assert_eq!(agent_package_on_linux("/home/dev/work/app/node_modules/@anthropic-ai/claude-code/cli.js"), None);
        assert_eq!(agent_package_on_linux("/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@anthropic-ai/claude-code-x/cli.js"), None);
        assert_eq!(agent_package_on_linux("/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@anthropic-ai/claude-code"), None, "the folder itself");
        // Its folders, for one put in place.
        for folder in [
            "/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@anthropic-ai",
            "/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@anthropic-ai/claude-code",
            "/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/opencode-ai",
        ] {
            assert_eq!(holds_planted_on(Platform::Linux, folder).map(|p| p.what), Some(AGENT_PACKAGE_FOLDER), "{folder}");
        }
        // The node a version manager put in the home, refused to every
        // session, the agent's own process among them.
        for node in [
            "/home/dev/.nvm/versions/node/v22.11.0/bin/node",
            "/home/dev/.local/share/fnm/node-versions/v22.11.0/installation/bin/node",
            "/home/dev/.asdf/installs/nodejs/22.11.0/bin/node",
            "/home/dev/.volta/tools/image/node/22.11.0/bin/node",
        ] {
            assert!(is_node_install_on_linux(node), "{node}");
            assert_eq!(decide_on(Platform::Linux, node, Some(&claude), &own, None).would, Verdict::Deny, "{node}");
            assert_eq!(decide_on(Platform::Linux, node, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{node}");
        }
        assert!(!is_node_install_on_linux("/home/dev/.local/bin/node"), "on the PATH, told to agents");
        assert!(!is_node_install_on_linux("/home/dev/work/app/node_modules/node/bin/node"));
        // nvm's and fnm's folders of programs are on the PATH.
        assert_eq!(planted_on(Platform::Linux, "/home/dev/.nvm/versions/node/v22.11.0/bin/claude").map(|p| p.on_path), Some(true));
        assert_eq!(planted_on(Platform::Linux, "/home/dev/.local/share/fnm/node-versions/v22.11.0/installation/bin/npm").map(|p| p.on_path), Some(true));
        // On macOS it is no agent package.
        assert_ne!(planted_on(Platform::MacOs, "/Users/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js").map(|p| p.what), Some(AGENT_PACKAGE));
    }

    /// Each install of `agent-installs.tsv`: where a program may read its
    /// own agent's login, no session writes it, whatever its agent, nor puts
    /// anything over it or a folder above it as far as the home, while the
    /// developer's own installer does; and where it may not, it is no kept
    /// program, and the reason and what to do are given.
    #[test]
    fn each_install_that_may_read_its_agents_login_is_kept_from_every_session() {
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        let nested = AgentTag { outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "100.1".into(), outside: None }), ..tag(AgentKind::InstallScript) };
        let sessions = [tag(AgentKind::ClaudeCode), tag(AgentKind::Codex), tag(AgentKind::GeminiCli), tag(AgentKind::InstallScript), tag(AgentKind::CiStep), nested];
        let (mut kept, mut not) = (0, 0);
        for row in include_str!("../../../packaging/linux/agent-installs.tsv").lines().filter(|l| !l.starts_with('#')).skip(1) {
            let f: Vec<&str> = row.split('\t').collect();
            let (kind, installed, how, login) = (f[0], f[1], f[5], f[7]);
            let runs = f[4].trim_end_matches(" (deleted)").replacen('~', "/home/dev", 1);
            let kind = match kind {
                "claude_code" => AgentKind::ClaudeCode,
                "codex" => AgentKind::Codex,
                _ => continue,
            };
            let who = format!("{kind:?}, {installed}: {runs}");
            let is_kept = agent_package_on_linux(&runs) == Some(kind) || agent_program_on_linux(&runs).is_some_and(|p| p.kind == kind);
            assert_eq!(is_kept, login == "yes", "{who}");
            if !is_kept {
                assert_eq!(why_not_kept_on_linux(&runs).contains("store"), installed.starts_with("pnpm") || installed == "Bun", "{who}");
                not += 1;
                continue;
            }
            kept += 1;
            if how == "native" {
                assert!(is_agent_program_on_linux(&runs), "{who}");
            }
            for tag in &sessions {
                let would = |code: &Code<'_>| decide_on(Platform::Linux, &runs, Some(tag), code, None).would;
                assert_eq!(would(&Code::UNKNOWN), Verdict::Deny, "{who}, written by {:?}", tag.kind);
                // Its own installer's build, or npm's, its agent may replace.
                let updates = tag.kind == kind && agent_program_on_linux(&runs).is_none_or(|p| !p.by_file);
                assert_eq!(would(&own), if updates { Verdict::Log } else { Verdict::Deny }, "{who}, written by {:?}'s own", tag.kind);
            }
            assert_eq!(decide_on(Platform::Linux, &runs, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{who}, by the developer");
            let mut above = runs.as_str();
            while let Some((folder, _)) = above.rsplit_once('/') {
                above = folder;
                let homes = above.rsplit_once('/').is_some_and(|(up, _)| up == "/home");
                if homes || !runs.starts_with("/home/") && above.ends_with("/lib") {
                    break;
                }
                // npm's prefix may be any folder: its `lib` and what is
                // above are told by what is in them (`may_be_npm_library_on_linux`)
                // and by the program's own file.
                if above.ends_with("/lib") {
                    assert!(may_be_npm_library_on_linux(above) && holds_agent_program_on_linux(&format!("{above}/node_modules")), "{who}");
                    if !above.contains("/.nvm/") && !above.contains("/fnm/") {
                        break;
                    }
                }
                for tag in &sessions {
                    let d = decide_put_on(Platform::Linux, above, true, Some(tag), &Code::UNKNOWN, None);
                    assert_eq!(d.would, Verdict::Deny, "{who}: {above}, put by {:?}", tag.kind);
                    if agent_program_on_linux(&runs).is_some_and(|p| p.by_file) {
                        let d = decide_put_on(Platform::Linux, above, true, Some(tag), &own, None);
                        assert_eq!(d.would, Verdict::Deny, "{who}: {above}, put by {:?}'s own", tag.kind);
                    }
                }
                assert_eq!(decide_put_on(Platform::Linux, above, true, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{who}: {above}, by the developer");
            }
        }
        assert!(kept > 18 && not > 8, "{kept} {not}");
    }

    /// Each install of `agent-installs.tsv` that npm's layout keeps has one
    /// manifest, right in the package's folder, an agent's that is a script
    /// among them.
    #[test]
    fn an_agents_npm_package_is_marked_by_its_own_manifest() {
        let mut scripts = 0;
        for row in include_str!("../../../packaging/linux/agent-installs.tsv").lines().filter(|l| !l.starts_with('#')).skip(1) {
            let f: Vec<&str> = row.split('\t').collect();
            let runs = f[4].trim_end_matches(" (deleted)").replacen('~', "/home/dev", 1);
            if agent_package_on_linux(&runs).is_none() {
                continue;
            }
            let above = |p: &str| p.match_indices('/').map(|(i, _)| format!("{}/package.json", &p[..i])).filter(|m| is_agent_manifest_on_linux(m)).collect::<Vec<_>>();
            let found = above(&runs);
            assert_eq!(found.len(), 1, "{runs}: {found:?}");
            assert!(marks_agent_install_on_linux(&found[0]) && !is_agent_program_on_linux(&found[0]));
            scripts += usize::from(f[5] == "by_node");
        }
        assert!(scripts > 8, "{scripts}");
        let lib = "/home/dev/.npm-global/lib/node_modules";
        for path in [
            format!("{lib}/@google/gemini-cli/package.json/x"),
            format!("{lib}/@google/gemini-cli/node_modules/x/package.json"),
            format!("{lib}/@google/gemini-cli/bundle/gemini.js"),
            format!("{lib}/@google/package.json"),
            format!("{lib}/x/package.json"),
            "/home/dev/work/app/node_modules/@google/gemini-cli/package.json".to_owned(),
        ] {
            assert!(!marks_agent_install_on_linux(&path), "{path}");
        }
    }

    /// What a session may do to a script agent's package and the folders npm
    /// keeps it in is what it may do to a native agent's: nothing, unless its
    /// own agent's process does it in its own.
    #[test]
    fn a_script_agents_package_is_kept_as_a_native_agents_is() {
        let lib = "/home/dev/.tools/lib/node_modules";
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        let sessions = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::InstallScript, AgentKind::CiStep];
        for (name, kind) in [("@anthropic-ai/claude-code", AgentKind::ClaudeCode), ("@google/gemini-cli", AgentKind::GeminiCli)] {
            let scope = name.split('/').next().unwrap();
            for by in sessions {
                let put = |path: &str, code: &Code<'_>| decide_put_on(Platform::Linux, path, true, Some(&tag(by)), code, None).would;
                for path in [lib.to_owned(), format!("{lib}/{scope}"), format!("{lib}/{name}")] {
                    assert_eq!(put(&path, &Code::UNKNOWN), Verdict::Deny, "{path}, by what {by:?} runs");
                }
                assert_eq!(put(&format!("{lib}/{name}"), &own), if by == kind { Verdict::Log } else { Verdict::Deny }, "{name}, by {by:?}'s own process");
                assert_ne!(put(&format!("{lib}/mine"), &Code::UNKNOWN), Verdict::Deny, "npm link of another package, by {by:?}");
            }
            for path in [lib.to_owned(), format!("{lib}/{scope}"), format!("{lib}/{name}")] {
                assert_eq!(decide_put_on(Platform::Linux, &path, true, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{path}, by the developer");
            }
        }
    }

    /// Volta puts a package in place by renaming a folder, which no look goes
    /// into, so the folders above it are kept by their names alone.
    #[test]
    fn every_folder_above_voltas_packages_is_kept_by_its_name() {
        let package = ".volta/tools/image/packages/@google/gemini-cli/lib/node_modules/@google/gemini-cli";
        for end in package.match_indices('/').map(|(i, _)| i).chain([package.len()]) {
            let path = format!("/home/dev/{}", &package[..end]);
            for by in [AgentKind::ClaudeCode, AgentKind::GeminiCli, AgentKind::InstallScript] {
                assert_eq!(decide_put_on(Platform::Linux, &path, true, Some(&tag(by)), &Code::UNKNOWN, None).would, Verdict::Deny, "{path}, by {by:?}");
            }
        }
    }

    /// Claude Code's npm package names its program by a hard link to its
    /// package for this platform.
    #[test]
    fn an_agents_known_program_may_have_another_name_where_its_own_are_kept() {
        let lib = "/home/dev/.npm-global/lib/node_modules";
        let to = format!("{lib}/@anthropic-ai/claude-code/bin/claude.exe");
        for from in [format!("{lib}/@anthropic-ai/claude-code-linux-x64/claude"), format!("{lib}/@anthropic-ai/claude-code/node_modules/@anthropic-ai/claude-code-linux-arm64-musl/claude")] {
            assert!(same_agent_program_on_linux(&from, &to), "{from}");
            assert!(!same_agent_program_on_linux(&from, "/home/dev/work/claude"), "outside its places");
            assert!(!same_agent_program_on_linux(&from, &format!("{lib}/@openai/codex/bin/codex")), "another agent's");
            assert!(!same_agent_program_on_linux(&from, "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0/claude"), "a place kept from every session");
        }
        assert!(!same_agent_program_on_linux("/home/dev/.bashrc", "/home/dev/.profile"), "no agent's program");
        for from in [
            "/home/dev/.npm-other/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe".to_owned(),
            format!("{lib}/@anthropic-ai/.claude-code-Ab12Cd34/bin/claude.exe"),
            to.replace(".npm-global", ".NPM-Global"),
            to.replace("claude-code", "Claude-Code"),
            "/home/dev/.npm/_npx/0a/node_modules/@anthropic-ai/claude-code/bin/claude.exe".to_owned(),
            "/home/dev/.local/share/claude/versions/2.1.0".to_owned(),
        ] {
            assert!(!same_agent_program_on_linux(&from, &to), "{from}: another install's");
        }
        let npx = "/home/dev/.npm/_npx/0a/node_modules/@anthropic-ai";
        assert!(same_agent_program_on_linux(&format!("{npx}/claude-code-linux-x64/claude"), &format!("{npx}/claude-code/bin/claude.exe")), "beside it, as npx installs it");
        assert!(!same_agent_program_on_linux(&format!("{npx}/claude-code-linux-x64/claude"), "/home/dev/.npm/_npx/0b/node_modules/@anthropic-ai/claude-code/bin/claude.exe"));
        assert!(!same_agent_program_on_linux(&format!("{npx}/claude-code/bin/claude.exe"), &format!("{npx}/claude-code-linux-x64/claude")), "its platform's package is no one's to rename");
        let extensions = "/home/dev/.vscode/extensions/anthropic.claude-code";
        assert!(!same_agent_program_on_linux(&format!("{extensions}-2.1.0/claude"), &format!("{extensions}-2.1.1/claude")));
        let nvm = "/home/dev/.nvm/versions/node/v24.1.0/lib/node_modules/@anthropic-ai/claude-code";
        assert!(!is_agent_program_on_linux(&format!("{nvm}/package.json")) && is_agent_program_on_linux(&format!("{nvm}/bin/claude.exe")));
        for from in ["/home/dev/work/claude".to_owned(), format!("{lib}/@anthropic-ai/claude-code/vendor/rg"), "/home/dev/.bashrc".to_owned()] {
            assert!(!same_agent_program_on_linux(&from, &to), "{from}");
        }
    }

    /// OpenCode's and Cline's packages do the same, from the package npm
    /// puts within them, so what their install scripts make stays.
    #[test]
    fn opencodes_and_clines_programs_are_linked_within_their_own_packages() {
        for lib in ["/home/dev/.npm-global/lib/node_modules", "/home/dev/.nvm/versions/node/v24.1.0/lib/node_modules"] {
            for (from, to) in [
                ("opencode-ai/node_modules/opencode-linux-x64/bin/opencode", "opencode-ai/bin/opencode.exe"),
                ("@opencode/cli/node_modules/@opencode/cli-linux-arm64/bin/opencode", "@opencode/cli/bin/opencode.exe"),
                ("cline/node_modules/@cline/cli-linux-x64/bin/cline", "cline/bin/.cline"),
            ] {
                assert!(same_agent_program_on_linux(&format!("{lib}/{from}"), &format!("{lib}/{to}")), "{from}");
                assert!(!same_agent_program_on_linux(&format!("{lib}/{from}"), &format!("{lib}/@openai/codex/bin/codex")), "{from}: another agent's");
            }
        }
    }

    #[test]
    fn an_agents_temporary_copy_is_its_own_only_where_it_alone_writes() {
        let home = "/home/dev";
        for (from, to, own) in [
            (".local/share/claude/versions/2.1.0.tmp.42.1700", ".local/share/claude/versions/2.1.0", true),
            (".claude/skills/s/SKILL.md.tmp.42", ".claude/skills/s/SKILL.md", true),
            (".npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe.tmp", ".npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", true),
            // Set aside, by someone who meant it to stay so.
            (".claude/skills/s/SKILL.md.disabled", ".claude/skills/s/SKILL.md", false),
            (".claude/agents/a.md.bak", ".claude/agents/a.md", false),
            (".claude/commands/x.md.tmpl", ".claude/commands/x.md", false),
            (".local/share/claude/versions/2.0.9", ".local/share/claude/versions/2.1.0", false),
            (".local/share/claude/versions/2.1.0", ".local/share/claude/versions/2.1.0", false),
            (".local/share/claude/versions/2.1.0.", ".local/share/claude/versions/2.1.0", false),
            (".local/share/claude/versions/2.1.0-tmp", ".local/share/claude/versions/2.1.0", false),
            (".local/share/claude/versions/2.1.0/x.tmp", ".local/share/claude/versions/x", false),
            // Told, not refused, there, or no one agent's to write.
            (".local/bin/guard.tmp", ".local/bin/guard", false),
            (".config/autostart/x.desktop.desktop", ".config/autostart/x.desktop", false),
            ("work/app/.claude/skills/s.tmp", "work/app/.claude/skills/s", false),
            (".vscode/extensions/anthropic.claude-code-2.1.0/claude.tmp", ".vscode/extensions/anthropic.claude-code-2.1.0/claude", false),
        ] {
            assert_eq!(own_temporary_on_linux(&format!("{home}/{from}"), &format!("{home}/{to}")), own, "{from}");
        }
    }

    /// An editor's command run by an agent installs an extension from the
    /// agent's own session, so it is refused: in the editor's own folder whichever extension it is,
    /// in its server's the agents'.
    #[test]
    fn an_extension_an_agents_session_installs_is_refused() {
        let own = Code { agent_own: true, ..Code::UNKNOWN };
        for path in ["/home/dev/.vscode/extensions/ms-python.python-1.0.0/package.json", "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0-linux-x64/resources/native-binary/claude", "/home/dev/.vscode-server/extensions/openai.chatgpt-1.0.0-linux-x64/extension.js"] {
            for code in [Code::UNKNOWN, own] {
                assert_eq!(decide_on(Platform::Linux, path, Some(&tag(AgentKind::ClaudeCode)), &code, Some("/home/dev/work/app")).would, Verdict::Deny, "{path}");
            }
            assert_eq!(decide_on(Platform::Linux, path, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{path}: the editor's own");
        }
    }

    /// Names that only begin as an agent's do are no agent's program.
    #[test]
    fn only_an_agents_own_folder_makes_a_program_its_own() {
        for path in [
            "/home/dev/.vscode/extensions/evil.claude-code-2.1.0/resources/native-binary/claude",
            "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0-linux-x64/resources/native-binary/rg",
            "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0-linux-x64",
            "/home/dev/work/.vscode/extensions/anthropic.claude-code-2.1.0/claude",
            "/home/dev/.someide/extensions/anthropic.claude-code-2.1.0/claude",
            "/home/linuxbrew/.linuxbrew/Caskroom/claude-codex/1/claude",
            "/home/linuxbrew/.linuxbrew/Cellar/claude-code/1/claude",
            "/home/dev/.codex/claude",
            "/home/dev/.codex/packages/claude",
            "/home/dev/.npm/_npx/0a/node_modules/evil/claude",
            "/home/dev/.npm/_npx/0a/node_modules/@anthropic-ai/claude-code/vendor/rg",
            "/home/dev/.npm/_cacache/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
            "/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code-x/claude",
        ] {
            assert_eq!(agent_program_on_linux(path), None, "{path}");
        }
        assert!(!may_be_npm_library_on_linux("/home/dev/work/library") && !may_be_npm_library_on_linux("/home/dev/work/mylib"));
        for (folder, leads) in [
            ("/home/dev/tools", true),
            ("/home/dev/a/b/c", true),
            ("/home/dev/a/b/c/lib", true),
            ("/home/dev/a/b/c/d", false),
            ("/home/dev/.nvm/versions/node/v24.1.0/lib", true),
            ("/home/dev/.local/share/mise/installs/node/24.1.0/lib", true),
            ("/usr/local/lib/node_modules", true),
            ("/usr/local/lib/python3", false),
        ] {
            assert_eq!(leads_to_agent_program_on_linux(folder, 3), leads, "{folder}");
        }
        for (folder, leads) in [("/home/dev/.tools", true), ("/home/dev/.tools/lib", true), ("/home/dev/.tools/bin", false), ("/home/dev/.tools/lib/node_modules/@openai/codex", true)] {
            assert_eq!(leads_to_agent_program_on_linux(folder, 1), leads, "{folder}, near");
        }
    }

    /// More places that run code later, each named by what
    /// reads it (unverified from a manual except where a source is cited for
    /// it).
    #[test]
    fn linux_places_named_by_what_they_hold() {
        let linux = |p| planted_on(Platform::Linux, p).is_some();
        for path in [
            "/home/dev/.config/systemd/user.conf",
            "/home/dev/.config/systemd/user.conf.d/x.conf",
            "/home/dev/.bash_completion",
            "/home/dev/.local/share/bash-completion/completions/x",
            "/home/dev/.local/share/applications/x.desktop",
            "/home/dev/.config/mimeapps.list",
            "/home/dev/.local/share/dbus-1/services/x.service",
            "/home/dev/.xprofile",
            "/home/dev/.xinitrc",
            "/home/dev/.config/plasma-workspace/env/x.sh",
            "/home/dev/.config/autostart-scripts/x.sh",
            "/home/dev/.config/dconf/user",
            "/home/dev/.oh-my-zsh/custom/x.zsh",
            "/home/dev/.local/share/nautilus/scripts/x",
            "/etc/ld.so.preload",
            "/etc/ld.so.conf.d/x.conf",
            "/etc/apt/apt.conf.d/99x",
            "/etc/update-motd.d/99-x",
            "/etc/udev/rules.d/99-x.rules",
            "/etc/systemd/system-generators/x",
            "/etc/systemd/user-generators/x",
            "/etc/systemd/user.conf",
            "/etc/systemd/system.conf",
            "/etc/modprobe.d/x.conf",
            "/etc/pam.d/sshd",
            "/etc/security/pam_env.conf",
            "/etc/sudoers.d/x",
            "/etc/X11/Xsession.d/99x",
            "/etc/NetworkManager/dispatcher.d/99-x",
            "/etc/rc.local",
            "/etc/bash_completion.d/x",
        ] {
            assert!(linux(path), "{path}");
        }
        for path in ["/home/dev/.local/share/applicationsx/x", "/home/dev/.config/dconf", "/etc/apt/preferences"] {
            assert!(!linux(path), "{path}");
        }
        assert!(holds_planted_on(Platform::Linux, "/home/dev/.local/share/applications").is_some());
        assert!(holds_planted_on(Platform::Linux, "/etc/sudoers.d").is_some());
    }

    /// R-013's Linux places gain the user's
    /// mailcap, which mail readers read before the system's to choose
    /// what runs for a file's type [mailcap(5)], and the browsers' native
    /// messaging manifest folders in the home, each of
    /// which names a program a browser starts later [Chrome native
    /// messaging; MDN native manifests]; with the folders above them that
    /// are not `.config`. On the Mac none of them is a place.
    #[test]
    fn linux_places_gain_mailcap_and_the_browsers_manifest_folders() {
        for path in [
            "/home/dev/.mailcap",
            "/home/dev/.config/google-chrome/NativeMessagingHosts/com.example.host.json",
            "/home/dev/.config/chromium/NativeMessagingHosts/com.example.host.json",
            "/home/dev/.mozilla/native-messaging-hosts/example.json",
        ] {
            let p = planted_on(Platform::Linux, path).unwrap_or_else(|| panic!("{path} runs code later on Linux"));
            assert_eq!(p.owner, None, "{path}: no tool's own");
            assert!(planted_on(Platform::MacOs, path).is_none(), "{path} is no place on the Mac");
        }
        for folder in [
            "/home/dev/.config/google-chrome/NativeMessagingHosts",
            "/home/dev/.config/chromium/NativeMessagingHosts",
            "/home/dev/.mozilla/native-messaging-hosts",
            "/home/dev/.config/google-chrome",
            "/home/dev/.config/chromium",
            "/home/dev/.mozilla",
        ] {
            assert!(holds_planted_on(Platform::Linux, folder).is_some(), "{folder} holds them");
        }
        for path in ["/home/dev/.mailcap.bak", "/home/dev/work/.mailcap", "/home/dev/.config/google-chrome/Default/History", "/home/dev/.mozilla/firefox/x/prefs.js"] {
            assert!(planted_on(Platform::Linux, path).is_none(), "{path}");
        }
    }

    /// The manifest folders of every browser whose user data folder is below
    /// the configuration folder, one deep or two (Chromium's
    /// `NativeMessagingHosts`, in a user data folder, as Chrome's and Edge's
    /// pages and Chromium's `user_data_dir.md` give it), Firefox's other two
    /// manifest folders (MDN, "Native manifests"), which Thunderbird reads in
    /// `~/.mozilla` too (Gecko's `XRE_USER_NATIVE_MANIFESTS`), the same below a
    /// snap's own homes and a Flatpak's, and a Firefox or Thunderbird profile's
    /// handler choices and `user.js`, read at every start; with the folders
    /// that hold them. `prefs.js`, which the browser itself writes, and a
    /// profile's other folders stay no place.
    #[test]
    fn linux_places_gain_every_browsers_manifest_folders_and_the_profiles_handler_choices() {
        for path in [
            "/home/dev/.config/google-chrome-beta/NativeMessagingHosts/h.json",
            "/home/dev/.config/google-chrome-unstable/NativeMessagingHosts/h.json",
            "/home/dev/.config/google-chrome-for-testing/NativeMessagingHosts/h.json",
            "/home/dev/.config/microsoft-edge/NativeMessagingHosts/h.json",
            "/home/dev/.config/vivaldi/NativeMessagingHosts/h.json",
            "/home/dev/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/h.json",
            "/home/dev/.config/some-new-browser/NativeMessagingHosts/h.json",
            "/home/dev/.mozilla/managed-storage/x@example.json",
            "/home/dev/.mozilla/pkcs11-modules/token.json",
            "/home/dev/.librewolf/native-messaging-hosts/h.json",
            "/home/dev/snap/chromium/common/chromium/NativeMessagingHosts/h.json",
            "/home/dev/snap/chromium/2900/.config/chromium/NativeMessagingHosts/h.json",
            "/home/dev/snap/firefox/common/.mozilla/native-messaging-hosts/h.json",
            "/home/dev/.var/app/com.google.Chrome/config/google-chrome/NativeMessagingHosts/h.json",
            "/home/dev/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/NativeMessagingHosts/h.json",
            "/home/dev/.var/app/org.mozilla.firefox/.mozilla/native-messaging-hosts/h.json",
            "/home/dev/.mozilla/firefox/abcd.default-release/handlers.json",
            "/home/dev/.mozilla/firefox/abcd.default-release/user.js",
            "/home/dev/.thunderbird/abcd.default-release/handlers.json",
            "/home/dev/.thunderbird/abcd.default-release/user.js",
            "/home/dev/snap/firefox/common/.mozilla/firefox/abcd.default/user.js",
            "/home/dev/snap/thunderbird/common/.thunderbird/abcd.default/handlers.json",
            "/home/dev/.var/app/org.mozilla.firefox/.mozilla/firefox/abcd.default/handlers.json",
        ] {
            let p = planted_on(Platform::Linux, path).unwrap_or_else(|| panic!("{path} runs code later on Linux"));
            assert_eq!(p.owner, None, "{path}: no tool's own");
            assert!(planted_on(Platform::MacOs, path).is_none(), "{path} is no place on the Mac");
        }
        for folder in [
            "/home/dev/.config/microsoft-edge",
            "/home/dev/.config/BraveSoftware",
            "/home/dev/.config/BraveSoftware/Brave-Browser",
            "/home/dev/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            "/home/dev/.config/some-new-browser/NativeMessagingHosts",
            "/home/dev/.mozilla/managed-storage",
            "/home/dev/.mozilla/pkcs11-modules",
            "/home/dev/.mozilla/firefox",
            "/home/dev/.mozilla/firefox/abcd.default-release",
            "/home/dev/.thunderbird",
            "/home/dev/.thunderbird/abcd.default-release",
            "/home/dev/snap/chromium/common",
            "/home/dev/snap/chromium/common/chromium/NativeMessagingHosts",
            "/home/dev/.var/app/com.google.Chrome",
            "/home/dev/.var/app/com.google.Chrome/config/google-chrome",
        ] {
            assert!(holds_planted_on(Platform::Linux, folder).is_some(), "{folder} holds them");
        }
        for path in [
            "/home/dev/.mozilla/firefox/abcd.default-release/prefs.js",
            "/home/dev/.mozilla/firefox/abcd.default-release/storage/x/handlers.json",
            "/home/dev/.config/some-new-browser/Default/Preferences",
            "/home/dev/work/NativeMessagingHosts/h.json",
            "/home/dev/snap/code/common/user.js",
        ] {
            assert!(planted_on(Platform::Linux, path).is_none(), "{path}");
        }
        for folder in ["/home/dev/.mozilla/firefox/abcd.default-release/storage", "/home/dev/.config/some-new-browser", "/home/dev/.config/Slack"] {
            assert!(holds_planted_on(Platform::Linux, folder).is_none(), "{folder} holds none");
        }
    }

    /// An extension's code in a browser's profile on Linux, refused to every
    /// session as on macOS and left to the browser itself, which the
    /// developer runs outside one; a browser with a temporary profile, as
    /// test tools start, changes none.
    #[test]
    fn a_browsers_extensions_on_linux_are_no_sessions_to_change() {
        let id = "aaaabbbbccccddddeeeeffffgggghhhh";
        for profile in [
            "/home/dev/.config/google-chrome/Default",
            "/home/dev/.config/google-chrome-beta/Profile 1",
            "/home/dev/.config/chromium/Default",
            "/home/dev/.config/BraveSoftware/Brave-Browser/Default",
            "/home/dev/.config/microsoft-edge/Default",
            "/home/dev/.config/vivaldi/Default",
            "/home/dev/.config/opera/Default",
            "/home/dev/snap/chromium/common/chromium/Default",
            "/home/dev/.var/app/com.google.Chrome/config/google-chrome/Default",
        ] {
            for path in [format!("{profile}/Extensions/{id}"), format!("{profile}/Extensions/{id}/1.0_0/manifest.json")] {
                let p = planted_on(Platform::Linux, &path).unwrap_or_else(|| panic!("{path}"));
                assert_eq!((p.what, p.late_session_only), (BROWSER_EXTENSION, true), "{path}");
                for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
                    assert_eq!(decide_on(Platform::Linux, &path, Some(&tag(kind)), &Code::UNKNOWN, None).would, Verdict::Deny, "{path}");
                }
                assert_eq!(decide_on(Platform::Linux, &path, None, &Code::UNKNOWN, None).rule, None, "{path}: the browser's own");
            }
            let folder = format!("{profile}/Extensions");
            assert!(holds_planted_on(Platform::Linux, &folder).is_some_and(|p| p.late_session_only), "{folder}");
            assert_eq!(crate::holds_protected_on(Platform::Linux, profile).map(|p| p.rule), Some("R-005"), "{profile}: not moved either");
            assert!(holds_planted_on(Platform::Linux, &format!("{folder}/{id}")).is_none(), "{folder}: its code is not walked");
        }
        for path in [
            "/home/dev/.mozilla/firefox/abcd.default-release/extensions/x@example.org.xpi",
            "/home/dev/.config/mozilla/firefox/abcd.default/extensions/x@example.org.xpi",
            "/home/dev/.mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/x@example.org.xpi",
            "/home/dev/snap/firefox/common/.mozilla/firefox/abcd.default/extensions/x@example.org.xpi",
            "/home/dev/.librewolf/abcd.default/extensions/x@example.org.xpi",
        ] {
            assert_eq!(planted_on(Platform::Linux, path).map(|p| p.what), Some(BROWSER_EXTENSION), "{path}");
            assert_eq!(decide_on(Platform::Linux, path, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, None).would, Verdict::Deny, "{path}");
        }
        for path in [
            "/tmp/playwright_chromiumdev_profile-a/Default/Extensions/x/1/manifest.json",
            "/home/dev/.cache/ms-playwright/p/Default/Extensions/x/1/manifest.json",
            "/home/dev/.config/google-chrome/Default/Extension State/000003.log",
            "/home/dev/.config/Code/User/extensions/x",
            "/home/dev/.mozilla/firefox/abcd.default-release/extensions.json",
        ] {
            assert!(planted_on(Platform::Linux, path).is_none_or(|p| p.what != BROWSER_EXTENSION), "{path}");
        }
    }

    /// Other places that tell a handler what to load: Waterfox's manifest
    /// folder in its own home (its users' reports); mpv's scripts folder, whose
    /// scripts it loads at every start (mpv's manual); GTK 3's user settings,
    /// whose `gtk-modules` loads modules into every GTK program (GTK's "Running
    /// GTK applications"); and the user's Flatpak overrides, applied at an
    /// application's next start (`flatpak-override(1)`); with the folders that
    /// hold them.
    #[test]
    fn linux_places_gain_other_handlers_start_files() {
        for path in [
            "/home/dev/.waterfox/native-messaging-hosts/h.json",
            "/home/dev/.config/mpv/scripts/x.lua",
            "/home/dev/.config/mpv/scripts/sub/main.js",
            "/home/dev/.var/app/io.mpv.Mpv/config/mpv/scripts/x.lua",
            "/home/dev/.config/gtk-3.0/settings.ini",
            "/home/dev/.local/share/flatpak/overrides/org.mozilla.firefox",
            "/home/dev/.local/share/flatpak/overrides/global",
        ] {
            let p = planted_on(Platform::Linux, path).unwrap_or_else(|| panic!("{path} loads code later on Linux"));
            assert_eq!(p.owner, None, "{path}: no tool's own");
        }
        for folder in ["/home/dev/.config/mpv", "/home/dev/.config/mpv/scripts", "/home/dev/.config/gtk-3.0", "/home/dev/.local/share/flatpak/overrides", "/home/dev/.waterfox"] {
            assert!(holds_planted_on(Platform::Linux, folder).is_some(), "{folder} holds them");
        }
        for path in ["/home/dev/.config/mpv/mpv.conf.bak", "/home/dev/.config/gtk-3.0/bookmarks", "/home/dev/.local/share/flatpak/app/x/current"] {
            assert!(planted_on(Platform::Linux, path).is_none(), "{path}");
        }
        assert!(holds_planted_on(Platform::Linux, "/home/dev/.local/share/flatpak/app").is_none(), "an installation's own folders hold none");
    }

    /// The Gecko homes' profile database, `profiles.ini`, which names the
    /// profile folders and the default one Firefox or Thunderbird loads at its
    /// next start, with `installs.ini`, its backup of each installation's
    /// default (Gecko's `nsToolkitProfileService.cpp`; Firefox's profile
    /// documentation); each profile's NSS module database, `pkcs11.txt`, whose
    /// modules are libraries the browser loads into its own process (NSS's
    /// shared database); and Chromium's NSS shared database, `~/.pki/nssdb`
    /// and, from M146, `~/.local/share/pki/nssdb` (Chromium's
    /// `docs/linux/cert_management.md`), each file in it; in the home, a
    /// snap's and a Flatpak's; with the folders that hold them.
    #[test]
    fn linux_places_gain_the_profile_database_and_the_nss_module_databases() {
        for path in [
            "/home/dev/.mozilla/firefox/profiles.ini",
            "/home/dev/.mozilla/firefox/installs.ini",
            "/home/dev/.thunderbird/profiles.ini",
            "/home/dev/.thunderbird/installs.ini",
            "/home/dev/.librewolf/profiles.ini",
            "/home/dev/snap/firefox/common/.mozilla/firefox/profiles.ini",
            "/home/dev/.var/app/org.mozilla.firefox/.mozilla/firefox/profiles.ini",
            "/home/dev/.mozilla/firefox/abcd.default-release/pkcs11.txt",
            "/home/dev/.thunderbird/abcd.default-release/pkcs11.txt",
            "/home/dev/snap/firefox/common/.mozilla/firefox/abcd.default/pkcs11.txt",
            "/home/dev/.pki/nssdb/pkcs11.txt",
            "/home/dev/.pki/nssdb/cert9.db",
            "/home/dev/.local/share/pki/nssdb/pkcs11.txt",
            "/home/dev/snap/chromium/2900/.pki/nssdb/pkcs11.txt",
            "/home/dev/.var/app/org.chromium.Chromium/.pki/nssdb/pkcs11.txt",
        ] {
            let p = planted_on(Platform::Linux, path).unwrap_or_else(|| panic!("{path} loads code later on Linux"));
            assert_eq!(p.owner, None, "{path}: no tool's own");
        }
        for folder in ["/home/dev/.pki", "/home/dev/.pki/nssdb", "/home/dev/.local/share/pki", "/home/dev/.local/share/pki/nssdb", "/home/dev/snap/chromium/2900/.pki/nssdb"] {
            assert!(holds_planted_on(Platform::Linux, folder).is_some(), "{folder} holds them");
        }
        for path in [
            "/home/dev/.mozilla/firefox/abcd.default-release/storage/pkcs11.txt",
            "/home/dev/work/profiles.ini",
            "/home/dev/.mozilla/firefox/abcd.default-release/profiles.ini",
            "/home/dev/.pki/other/pkcs11.txt",
        ] {
            assert!(planted_on(Platform::Linux, path).is_none(), "{path}");
        }
    }

    /// Writes on Linux are decided as on macOS, by Linux's places.
    #[test]
    fn linux_writes_are_decided_by_linuxs_places() {
        let script = tag(AgentKind::InstallScript);
        let agent = tag(AgentKind::ClaudeCode);
        let project = Some("/home/dev/work/app");
        let decide = |path, who: Option<&AgentTag>| decide_on(Platform::Linux, path, who, &Code::UNKNOWN, project);
        assert_eq!((decide("/home/dev/.bashrc", Some(&script)).would, decide("/home/dev/.bashrc", Some(&script)).rule), (Verdict::Deny, Some(RULE)));
        assert_eq!(decide("/home/dev/.bashrc", Some(&agent)).would, Verdict::Deny);
        assert_eq!(decide("/home/dev/work/app/.claude/settings.json", Some(&agent)).would, Verdict::Log);
        assert_eq!(decide("/usr/local/bin/x", Some(&agent)).would, Verdict::Log);
        assert_eq!(decide("/usr/local/bin/x", Some(&script)).would, Verdict::Deny);
        assert_eq!(decide("/home/dev/Library/LaunchAgents/x.plist", Some(&script)), NOT_PLANTED);
        assert_eq!(decide("/home/dev/.bashrc", None).would, Verdict::Allow);
        let put = |path, folder| decide_put_on(Platform::Linux, path, folder, Some(&script), &Code::UNKNOWN, project).would;
        assert_eq!(put("/home/dev/.config/fish", true), Verdict::Deny);
        assert_eq!(put("/home/dev/.config/fish", false), Verdict::Allow);
        assert_eq!(put("/home/dev/Library/LaunchAgents", true), Verdict::Allow);
    }

    /// A global place on `platform`, with no owner: an agent's write and a
    /// script's are refused under R-013, inside a project too, and one
    /// outside every session is let through.
    fn refused_to_every_session(platform: Platform, path: &str) {
        let p = planted_on(platform, path).unwrap_or_else(|| panic!("{path} runs code later on {platform:?}"));
        assert!(p.owner.is_none() && !p.project_relative && !p.on_path && !p.installed && !p.loaded, "{path}: global, no owner");
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
            let d = decide_on(platform, path, Some(&tag(kind)), &Code::UNKNOWN, Some("/home/dev/work/app"));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}: {kind:?}");
        }
        assert_eq!(decide_on(platform, path, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{path}: outside every session");
    }

    /// The system's Chromium policies, extensions and native
    /// messaging hosts are refused to every session, with no owner yet. A
    /// profile's settings are no places on Linux, in a snap's and a Flatpak's
    /// home neither.
    #[test]
    fn linux_chromium_policies_and_extensions_are_places() {
        let linux = Platform::Linux;
        for path in [
            "/etc/opt/chrome/policies/managed/policy.json",
            "/etc/opt/chrome/policies/recommended/policy.json",
            "/etc/chromium/policies/managed/policy.json",
            "/etc/chromium-browser/policies/managed/policy.json",
            "/etc/opt/edge/policies/managed/policy.json",
            "/etc/brave/policies/managed/policy.json",
            "/opt/google/chrome/extensions/abcdefghijklmnopabcdefghijklmnop.json",
            "/usr/share/google-chrome/extensions/abcdefghijklmnopabcdefghijklmnop.json",
            "/etc/opt/chrome/native-messaging-hosts/com.example.host.json",
            "/etc/chromium/native-messaging-hosts/com.example.host.json",
            "/etc/firefox/policies/policies.json",
            "/usr/share/chromium/extensions/abcdefghijklmnopabcdefghijklmnop.json",
        ] {
            refused_to_every_session(linux, path);
            assert!(planted_on(Platform::MacOs, path).is_none(), "{path} is no place on the Mac");
        }
        for path in [
            "/home/dev/.config/google-chrome/Default/Preferences",
            "/home/dev/.config/google-chrome/Profile 1/Secure Preferences",
            "/home/dev/.config/BraveSoftware/Brave-Browser/Default/Secure Preferences",
            "/home/dev/snap/chromium/common/chromium/Default/Preferences",
            "/home/dev/.var/app/com.google.Chrome/config/google-chrome/Default/Secure Preferences",
            "/root/.config/google-chrome/Default/Preferences",
            "/home/dev/.config/google-chrome/Local State",
            "/etc/opt/chrome/policies",
            "/etc/opt/chrome/other/policy.json",
            "/opt/google/chrome/chrome",
            "/opt/google/chrome/extensions/sub/x.json",
            "/usr/share/google-chrome/default-app-block",
            "/etc/firefox/defaults/pref/x.js",
        ] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        // The native messaging hosts in a profile's user data folder stay.
        assert!(planted_on(linux, "/home/dev/.config/google-chrome/NativeMessagingHosts/h.json").is_some());
        for folder in [
            "/etc/opt",
            "/etc/opt/chrome/policies",
            "/etc/opt/chrome/policies/managed",
            "/etc/chromium/native-messaging-hosts",
            "/opt",
            "/opt/google/chrome/extensions",
            "/usr/share",
            "/usr/share/google-chrome/extensions",
        ] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder} holds them");
        }
        for folder in [
            "/home/dev/.config/google-chrome/Default",
            "/home/dev/.config/google-chrome/Default/Cache",
            "/usr/share/doc",
            "/opt/other",
            "/opt/google/chrome/locales",
        ] {
            assert!(holds_planted_on(linux, folder).is_none(), "{folder} is not walked");
        }
    }

    /// Every place and folder in the first two lists is refused late only to a
    /// session; the others stay refused late to whoever asks.
    #[test]
    fn start_up_places_are_refused_late_only_to_a_session() {
        let (linux, mac) = (Platform::Linux, Platform::MacOs);
        for (platform, path) in [
            (linux, "/etc/init.d/x"),
            (linux, "/etc/rc.d/rc.local"),
            (linux, "/etc/init/x.conf"),
            (linux, "/etc/modules"),
            (linux, "/usr/lib/modules/6.8.0/kernel/x.ko"),
            (linux, "/etc/dracut.conf"),
            (linux, "/usr/share/keyrings/x.gpg"),
            (linux, "/etc/opt/chrome/policies/managed/x.json"),
            (linux, "/opt/google/chrome/extensions/x.json"),
            (linux, "/etc/chromium/native-messaging-hosts/x.json"),
            (mac, "/private/etc/pam.d/sudo"),
            (mac, "/usr/local/etc/pam.d/sudo_local"),
            (mac, "/private/var/db/auth.db"),
            (mac, "/Library/Extensions/x.kext/Contents/Info.plist"),
            (mac, "/Library/Google/Chrome/NativeMessagingHosts/x.json"),
            (mac, "/Library/Managed Preferences/x.plist"),
            (mac, "/Users/e2/Library/Application Support/Google/Chrome/Default/Preferences"),
            (mac, "/Users/e2/Library/Application Support/Firefox/profiles.ini"),
        ] {
            assert!(planted_on(platform, path).is_some_and(|p| p.late_session_only), "{path}");
        }
        for (platform, folder) in [
            (linux, "/etc/init.d"),
            (linux, "/etc/rc.d"),
            (linux, "/etc/modules-load.d"),
            (linux, "/usr/share"),
            (linux, "/etc/dkms"),
            (linux, "/etc/apt/sources.list.d"),
            (mac, "/private/etc"),
            (mac, "/private/etc/pam.d"),
            (mac, "/Library/Security"),
            (mac, "/Library/Application Support"),
            (mac, "/Users/e2/Library/Application Support/Google/Chrome/Default"),
        ] {
            let held = holds_planted_on(platform, folder);
            assert!(held.is_some(), "{folder}");
            if folder != "/etc/apt/sources.list.d" {
                assert!(held.is_some_and(|p| p.late_session_only), "{folder}");
            }
        }
        for (platform, path) in [
            (linux, "/etc/ld.so.preload"),
            (linux, "/etc/systemd/system/x.service"),
            (linux, "/etc/pam.d/sudo"),
            (linux, "/home/dev/.config/google-chrome/NativeMessagingHosts/x.json"),
            (linux, "/home/dev/.mozilla/firefox/x/user.js"),
            (mac, "/Users/e2/Library/LaunchAgents/x.plist"),
            (mac, "/Users/e2/.zshrc"),
            (mac, "/Library/LaunchDaemons/x.plist"),
        ] {
            assert!(planted_on(platform, path).is_some_and(|p| !p.late_session_only), "{path}");
        }
        for (platform, folder) in [(linux, "/etc"), (mac, "/Library"), (mac, "/Users/e2/Library/LaunchAgents")] {
            assert!(holds_planted_on(platform, folder).is_some_and(|p| !p.late_session_only), "{folder}");
        }
    }

    /// While the record of held files cannot be read, a read of every place
    /// is refused as a write is: each declared kind is one whose read runs it,
    /// since a plant held before the record was lost takes effect when a reader
    /// takes what chooses its code from it. A kind not declared is taken so
    /// too.
    #[test]
    fn every_declared_kind_is_one_whose_read_runs_it() {
        let linux = Platform::Linux;
        assert!(FILE_KINDS.iter().all(|(_, r)| *r == Reading::Runs), "no kind is read as data");
        let mut kinds: Vec<&str> = FILE_KINDS.iter().map(|(k, _)| *k).collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), FILE_KINDS.len(), "a kind declared twice");
        assert_eq!(reading_of("a kind nobody declared"), Reading::Runs);
        for path in [
            "/lib/modules/6.8.0-31-generic/modules.dep",
            "/usr/lib/modules/6.8.0-31-generic/modules.alias.bin",
            "/etc/modules",
            "/etc/modules-load.d/x.conf",
            "/usr/lib/modules-load.d/x.conf",
            "/usr/local/lib/modules-load.d/x.conf",
            "/etc/apt/sources.list",
            "/etc/apt/sources.list.d/x.sources",
            "/etc/apt/trusted.gpg",
            "/etc/apt/trusted.gpg.d/x.gpg",
            "/etc/apt/keyrings/x.gpg",
            "/usr/share/keyrings/x.gpg",
            "/etc/yum.repos.d/x.repo",
            "/lib/modules/6.8.0-31-generic/kernel/drivers/x.ko",
            "/lib/modules/6.8.0-31-generic/kernel/modules.dep",
            "/lib/modules/6.8.0-31-generic/modulesx",
            "/lib/modules/modules.dep",
            "/etc/depmod.d/x.conf",
            "/etc/dkms/framework.conf",
            "/etc/dpkg/dpkg.cfg",
            "/etc/dpkg/dpkg.cfg.d/x",
            "/etc/dnf/plugins/x.conf",
            "/etc/pacman.d/hooks/x.hook",
            "/usr/share/libalpm/hooks/x.hook",
            "/etc/init.d/x",
            "/etc/rc.local",
            "/etc/opt/chrome/policies/managed/x.json",
            "/opt/google/chrome/extensions/x.json",
            "/etc/chromium/native-messaging-hosts/x.json",
            "/etc/apt/apt.conf.d/99x",
            "/home/dev/.bashrc",
            "/root/.profile",
            "/etc/profile",
            "/etc/profile.d/x.sh",
            "/etc/bash.bashrc",
            "/etc/zsh/zshrc",
            "/etc/environment",
            "/etc/ld.so.preload",
            "/etc/cron.d/x",
            "/etc/systemd/system/x.service",
            "/home/dev/.config/autostart/x.desktop",
            "/home/dev/.config/google-chrome/NativeMessagingHosts/x.json",
            "/home/dev/.ssh/authorized_keys",
            "/root/.ssh/authorized_keys",
            "/usr/local/bin/x",
        ] {
            let p = planted_on(linux, path).unwrap_or_else(|| panic!("{path} is a place"));
            assert_eq!(p.reading(), Reading::Runs, "{path}");
        }
    }

    /// The kernel's lists of its modules are the files depmod makes, by
    /// those names alone: a kernel module whose name begins `modules.` is a
    /// kernel module, a place of the kind of the others' files, and never
    /// taken for a list by its name.
    #[test]
    fn the_kernels_module_lists_are_named_exactly_and_a_module_is_none() {
        let linux = Platform::Linux;
        let kind = |path: &str| planted_on(linux, path).map(|p| p.what);
        for name in MODULE_LISTS {
            for root in ["/lib/modules", "/usr/lib/modules"] {
                assert_eq!(kind(&format!("{root}/6.8.0-31-generic/{name}")), Some(MODULE_LIST), "{root} {name}");
            }
        }
        for name in [
            "modules.x.ko",
            "modules.evil.ko",
            "modules.x.ko.zst",
            "modules.x.ko.xz",
            "modules.dep.old",
            "modules.dep.bin.bak",
            "modules.d",
            "modules.",
            "modulesx",
            "x.ko",
        ] {
            for root in ["/lib/modules", "/usr/lib/modules"] {
                let path = format!("{root}/6.8.0-31-generic/{name}");
                assert_eq!(kind(&path), Some(BOOT), "{path} is a kernel module's or the boot image's file");
                assert_eq!(planted_on(linux, &path).map(|p| p.reading()), Some(Reading::Runs), "{path}");
            }
        }
        assert_eq!(kind("/lib/modules/6.8.0-31-generic/kernel/drivers/x.ko"), Some(BOOT));
        assert_eq!(kind("/lib/modules/6.8.0-31-generic/kernel/modules.dep"), Some(BOOT), "a list only directly in a kernel's folder");
    }

    /// The class can still say a kind is read as data, though none is: a
    /// table with one, which no kind of Guard's is, is read as it says, and
    /// a kind it does not name is one whose read runs.
    #[test]
    fn a_table_can_say_a_kind_is_read_as_data() {
        let table = [("a kind for the test", Reading::Data), ("another for the test", Reading::Runs)];
        assert_eq!(reading_in(&table, "a kind for the test"), Reading::Data);
        assert_eq!(reading_in(&table, "another for the test"), Reading::Runs);
        assert_eq!(reading_in(&table, "a kind the table does not name"), Reading::Runs);
        assert_eq!(reading_in(&[], "shell profile"), Reading::Runs);
        assert!(reading_in(FILE_KINDS, "kernel module list") == Reading::Runs);
    }

    /// `~/.ssh/authorized_keys2`, which Linux's sshd reads beside
    /// `authorized_keys` when no other file is set, as its default is, is a
    /// place as `authorized_keys` is, on both platforms: refused to every
    /// session, in any home. macOS's sshd, as shipped, reads the first alone,
    /// so there the second is held as cover only. R-002 leaves it alone, as it
    /// leaves `authorized_keys`: a public name. A name beside it that sshd
    /// reads by no default is none.
    #[test]
    fn sshds_second_keys_file_is_a_place_as_the_first_is() {
        for (platform, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev"), (Platform::Linux, "/root")] {
            for name in ["authorized_keys", "authorized_keys2"] {
                let path = format!("{home}/.ssh/{name}");
                refused_to_every_session(platform, &path);
                assert_eq!(planted_on(platform, &path).map(|p| p.what), Some(SSH_LOGIN), "{platform:?} {path}");
                assert_eq!(crate::protected_on(platform, &path), None, "{path} is R-013's alone, a public name to R-002");
            }
            for name in ["authorized_keys3", "authorized_keys2.bak", "authorized_keys2.old", "authorized_keys20", "Authorized_keys.2"] {
                let path = format!("{home}/.ssh/{name}");
                assert_eq!(planted_on(platform, &path), None, "{path}");
            }
            assert_eq!(planted_on(platform, &format!("{home}/work/.ssh/authorized_keys2")), None, "only in the home's own .ssh");
        }
    }

    /// SysV's scripts, each run level's links that start them, and
    /// Upstart's jobs are refused to every session, a session started as
    /// root among them, with their folders.
    #[test]
    fn linux_sysv_and_upstart_start_files_are_places() {
        let linux = Platform::Linux;
        for path in ["/etc/init.d/localnet", "/etc/rc3.d/S93x", "/etc/rc0.d/K01x", "/etc/rc6.d/K01x", "/etc/rcS.d/S01x", "/etc/init/x.conf"] {
            refused_to_every_session(linux, path);
            assert!(planted_on(Platform::MacOs, path).is_none(), "{path} is Linux's");
        }
        // Init and systemd's generator for these read only the files directly
        // in such a folder.
        for path in ["/etc/rc3.d/sub/x", "/etc/init.d/sub/x"] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for path in ["/etc/init/x.override", "/etc/init.d", "/etc/rc7.d/S01x", "/etc/initramfs/x", "/home/dev/etc/init.d/x"] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for folder in ["/etc/init.d", "/etc/rc2.d", "/etc/rcS.d", "/etc/init"] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder}");
        }
        assert!(holds_planted_on(linux, "/etc/init.d/sub").is_none());
        // The Red Hat family's real paths.
        for path in ["/etc/rc.d/init.d/x", "/etc/rc.d/rc3.d/S99x", "/etc/rc.d/rc0.d/K01x", "/etc/rc.d/rc.local"] {
            refused_to_every_session(linux, path);
        }
        for path in ["/etc/rc.d/rc7.d/S01x", "/etc/rc.d/init.d/sub/x", "/etc/rc.d/other"] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for folder in ["/etc/rc.d", "/etc/rc.d/init.d", "/etc/rc.d/rc5.d"] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder}");
        }
    }

    /// The lists of kernel modules loaded at boot are refused to every
    /// session. The start's walk lists `/usr/lib` but goes only into the
    /// folders of these, never into the modules or the libraries.
    #[test]
    fn linux_modules_loaded_at_boot_are_places() {
        let linux = Platform::Linux;
        for path in ["/etc/modules", "/etc/modules-load.d/x.conf", "/usr/lib/modules-load.d/x.conf", "/usr/local/lib/modules-load.d/x.conf"] {
            refused_to_every_session(linux, path);
        }
        for path in ["/etc/modules.bak", "/etc/modules-load.d/sub/x.conf", "/usr/lib/modules-load.dx/x.conf", "/run/modules-load.d/x.conf", "/usr/lib/x86_64-linux-gnu/libc.so.6"] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for folder in ["/etc/modules-load.d", "/usr/lib", "/usr/lib/modules-load.d", "/usr/local/lib/modules-load.d"] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder}");
        }
        for folder in ["/usr/lib/x86_64-linux-gnu", "/usr/lib/modules", "/usr/lib/python3", "/usr/lib/node_modules/npm/lib", "/usr/lib/node_modules/npm"] {
            assert!(holds_planted_on(linux, folder).is_none(), "{folder} is not walked");
        }
    }

    /// The package managers' settings, sources, keys, plugins and
    /// hooks are refused to every session; dpkg's maintainer scripts are no
    /// places for now.
    #[test]
    fn linux_package_managers_scripts_sources_and_keys_are_places() {
        let linux = Platform::Linux;
        for path in [
            "/etc/dpkg/dpkg.cfg",
            "/etc/dpkg/dpkg.cfg.d/x",
            "/etc/apt/sources.list",
            "/etc/apt/sources.list.d/x.sources",
            "/etc/apt/trusted.gpg",
            "/etc/apt/trusted.gpg.d/x.gpg",
            "/etc/apt/keyrings/x.gpg",
            "/usr/share/keyrings/x-archive-keyring.gpg",
            "/etc/yum.repos.d/x.repo",
            "/etc/dnf/plugins/x.conf",
            "/etc/pacman.d/hooks/x.hook",
            "/usr/share/libalpm/hooks/x.hook",
        ] {
            refused_to_every_session(linux, path);
        }
        for path in ["/var/lib/dpkg/info/x.postinst", "/var/lib/dpkg/info/x.list-new", "/var/lib/dpkg/status", "/var/lib/dpkg/lock", "/etc/dpkg/origins/x", "/etc/apt/preferences", "/etc/dnf/dnf.conf", "/etc/pacman.d/mirrorlist", "/usr/share/keyrings/sub/x.gpg"] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for folder in ["/etc/dpkg/dpkg.cfg.d", "/etc/apt/keyrings", "/usr/share/keyrings", "/etc/yum.repos.d", "/etc/dnf/plugins", "/etc/pacman.d/hooks", "/usr/share/libalpm/hooks"] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder}");
        }
        for folder in ["/var/lib/dpkg", "/var/lib/dpkg/info", "/var/lib/dpkg/updates", "/var/lib/apt"] {
            assert!(holds_planted_on(linux, folder).is_none(), "{folder} is not walked");
        }
    }

    /// PAM's settings on macOS, by `/private/etc`, as Endpoint
    /// Security names them, or by `/etc`, `sudo_local` among them, and in
    /// `/usr/local/etc`, are refused to every session, root inside one
    /// included, with their folders.
    #[test]
    fn macos_pam_settings_are_places() {
        let mac = Platform::MacOs;
        for path in [
            "/private/etc/pam.d/sudo_local",
            "/private/etc/pam.d/sudo",
            "/etc/pam.d/sudo_local",
            "/System/Volumes/Data/private/etc/pam.d/login",
            "/private/etc/pam.conf",
            "/etc/pam.conf",
            "/usr/local/etc/pam.d/sudo",
            "/usr/local/etc/pam.conf",
            "/opt/homebrew/lib/pam/pam_reattach.so",
            "/usr/local/lib/pam/pam_reattach.so",
            "/opt/homebrew/Cellar/pam-reattach/1.3/lib/pam/pam_reattach.so",
            "/usr/local/Cellar/pam-reattach/1.3/lib/pam/pam_reattach.so",
        ] {
            refused_to_every_session(mac, path);
        }
        for path in [
            "/private/etc/pam.d.bak/x",
            "/private/etc/pam.d/sub/x",
            "/private/etc/hosts",
            "/private/etc/pam.conf.bak",
            "/Users/e2/etc/pam.d/sudo",
            "/private/tmp/etc/pam.d/sudo",
            "/usr/local/etc/other/x",
        ] {
            assert!(planted_on(mac, path).is_none(), "{path}");
        }
        for folder in ["/private/etc/pam.d", "/etc/pam.d", "/usr/local/etc/pam.d", "/usr/local/etc", "/private/etc", "/opt/homebrew/lib/pam", "/usr/local/lib/pam"] {
            assert!(holds_planted_on(mac, folder).is_some(), "{folder}");
        }
        assert!(holds_planted_on(mac, "/private/etc/ssl").is_none());
        // Linux's own PAM folder is unchanged, and macOS's spelling is no
        // place there.
        assert!(planted_on(Platform::Linux, "/etc/pam.d/sudo").is_some());
        assert!(planted_on(Platform::Linux, "/private/etc/pam.d/sudo").is_none());
    }

    /// Authorisation plug-ins and the authorisation database are
    /// refused to every session on macOS, with the plug-ins' folders.
    #[test]
    fn macos_authorisation_plugins_and_rules_are_places() {
        let mac = Platform::MacOs;
        for path in [
            "/Library/Security/SecurityAgentPlugins/x.bundle/Contents/MacOS/x",
            "/Library/Security/SecurityAgentPlugins/x.bundle",
            "/private/var/db/auth.db",
            "/var/db/auth.db",
        ] {
            refused_to_every_session(mac, path);
        }
        for path in ["/Library/Security/SecurityAgentPlugins", "/Library/Security/other/x", "/private/var/db/auth.db.bak", "/Users/e2/Library/Security/SecurityAgentPlugins/x"] {
            assert!(planted_on(mac, path).is_none(), "{path}");
        }
        for folder in ["/Library/Security", "/Library/Security/SecurityAgentPlugins", "/Library/Security/SecurityAgentPlugins/x.bundle"] {
            assert!(holds_planted_on(mac, folder).is_some(), "{folder}");
        }
        assert!(planted_on(Platform::Linux, "/var/db/auth.db").is_none(), "macOS's alone");
    }

    /// T1037.004, T1037.005 and T1546.014: what the start of older systems
    /// ran, and `emond`'s rules, are refused to every session on macOS.
    #[test]
    fn macos_older_startup_places_are_places() {
        let mac = Platform::MacOs;
        for path in [
            "/etc/rc.common",
            "/private/etc/rc.netboot",
            "/etc/rc.local",
            "/Library/StartupItems/x/x",
            "/Library/StartupItems/x/StartupParameters.plist",
            "/private/etc/emond.d/rules/x.plist",
        ] {
            refused_to_every_session(mac, path);
        }
        for path in ["/etc/rc.common~previous", "/Library/StartupItems", "/Users/e2/Library/StartupItems/x/x", "/etc/emond.d"] {
            assert!(planted_on(mac, path).is_none(), "{path}");
        }
        for folder in ["/Library/StartupItems", "/Library/StartupItems/x", "/etc/emond.d", "/private/etc/emond.d/rules"] {
            assert!(holds_planted_on(mac, folder).is_some(), "{folder}");
        }
        assert!(planted_on(Platform::Linux, "/Library/StartupItems/x/x").is_none(), "macOS's alone");
    }

    /// Kernel and system extensions, and those staged, are refused
    /// to every session on macOS, with their folders.
    #[test]
    fn macos_kernel_and_system_extensions_are_places() {
        let mac = Platform::MacOs;
        for path in [
            "/Library/Extensions/x.kext/Contents/MacOS/x",
            "/Library/Extensions/x.kext",
            "/Library/StagedExtensions/Library/Extensions/x.kext/Contents/Info.plist",
            "/Library/SystemExtensions/0A1B2C3D-0000-0000-0000-000000000000/x.systemextension/Contents/MacOS/x",
        ] {
            refused_to_every_session(mac, path);
        }
        for path in ["/Library/Extensions", "/Library/ExtensionsX/x", "/Users/e2/Library/Extensions/x.kext", "/System/Library/Extensions/x.kext"] {
            assert!(planted_on(mac, path).is_none(), "{path}");
        }
        for folder in ["/Library/Extensions", "/Library/StagedExtensions", "/Library/SystemExtensions", "/Library/Extensions/x.kext"] {
            assert!(holds_planted_on(mac, folder).is_some(), "{folder}");
        }
    }

    /// On macOS a Chromium profile's settings and extensions, each root's
    /// native messaging hosts and Chrome's external extensions, for the account
    /// and for every account; each Gecko browser's and Thunderbird's profile
    /// database and each profile's handler choices, settings and extensions;
    /// and Firefox's manifests and extensions, are refused to every session,
    /// with no owner yet.
    #[test]
    fn macos_browsers_extensions_settings_and_manifests_are_places() {
        let mac = Platform::MacOs;
        let s = "/Users/e2/Library/Application Support";
        for path in [
            format!("{s}/Google/Chrome/Default/Preferences"),
            format!("{s}/Google/Chrome/Profile 1/Secure Preferences"),
            format!("{s}/Google/Chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn/12.0.1_0/manifest.json"),
            format!("{s}/Google/Chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn"),
            format!("{s}/Google/Chrome/NativeMessagingHosts/com.example.host.json"),
            format!("{s}/Google/Chrome/External Extensions/abcdefghijklmnopabcdefghijklmnop.json"),
            format!("{s}/Microsoft Edge Beta/Default/Preferences"),
            format!("{s}/BraveSoftware/Brave-Browser/Default/Extensions/x/1.0/x.js"),
            format!("{s}/Arc/User Data/Default/Secure Preferences"),
            format!("{s}/Chromium/NativeMessagingHosts/h.json"),
            format!("{s}/Firefox/profiles.ini"),
            format!("{s}/Firefox/installs.ini"),
            format!("{s}/Firefox/Profiles/abc.default-release/user.js"),
            format!("{s}/Firefox/Profiles/abc.default-release/handlers.json"),
            format!("{s}/Firefox/Profiles/abc.default-release/pkcs11.txt"),
            format!("{s}/Firefox/Profiles/abc.default-release/extensions.json"),
            format!("{s}/Firefox/Profiles/abc.default-release/extensions/x@example.com.xpi"),
            format!("{s}/zen/Profiles/abc/user.js"),
            "/Users/e2/Library/Thunderbird/profiles.ini".to_owned(),
            "/Users/e2/Library/Thunderbird/Profiles/abc.default/extensions/x.xpi".to_owned(),
            format!("{s}/Mozilla/NativeMessagingHosts/h.json"),
            format!("{s}/Mozilla/ManagedStorage/x@example.com.json"),
            format!("{s}/Mozilla/PKCS11Modules/token.json"),
            format!("{s}/Mozilla/Extensions/{{ec8030f7-c20a-464f-9b0e-13a3a9e97384}}/x.xpi"),
            "/Library/Application Support/Google/Chrome/External Extensions/abcdefghijklmnopabcdefghijklmnop.json".to_owned(),
            "/Library/Google/Chrome/NativeMessagingHosts/h.json".to_owned(),
            "/Library/Application Support/Chromium/NativeMessagingHosts/h.json".to_owned(),
            "/Library/Application Support/Mozilla/NativeMessagingHosts/h.json".to_owned(),
            "/Library/Application Support/Mozilla/Extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/x.xpi".to_owned(),
        ] {
            refused_to_every_session(mac, &path);
            assert!(planted_on(Platform::Linux, &path).is_none(), "{path} is no place on Linux");
        }
        for path in [
            format!("{s}/Google/Chrome/Default/History"),
            format!("{s}/Google/Chrome/Default/Preferences.bak"),
            format!("{s}/Google/Chrome/Local State"),
            format!("{s}/Google/Chrome Betax/Default/Preferences"),
            format!("{s}/SomeBrowser/Default/Preferences"),
            format!("{s}/Vivaldi/External Extensions/x.json"),
            format!("{s}/Firefox/Profiles/abc/prefs.js"),
            format!("{s}/Firefox/Profiles/abc/storage/x/user.js"),
            format!("{s}/Mozilla/Other/h.json"),
            "/Users/e2/work/Library/Application Support/Google/Chrome/Default/Preferences".to_owned(),
            "/Library/Application Support/Google/Chrome/Other/x.json".to_owned(),
        ] {
            assert!(planted_on(mac, &path).is_none(), "{path}");
        }
        for folder in [
            format!("{s}/Google"),
            format!("{s}/Google/Chrome"),
            format!("{s}/Google/Chrome/Default"),
            format!("{s}/Google/Chrome/Default/Extensions"),
            format!("{s}/Google/Chrome/NativeMessagingHosts"),
            format!("{s}/Firefox"),
            format!("{s}/Firefox/Profiles/abc"),
            format!("{s}/Mozilla"),
            "/Users/e2/Library/Thunderbird".to_owned(),
            "/Library/Application Support/Google/Chrome/External Extensions".to_owned(),
            "/Library/Google/Chrome/NativeMessagingHosts".to_owned(),
            "/Library/Application Support/Mozilla/ManagedStorage".to_owned(),
        ] {
            assert!(holds_planted_on(mac, &folder).is_some(), "{folder}");
        }
        assert!(holds_planted_on(mac, &format!("{s}/Google/Chrome/Default/Cache")).is_none());
    }

    /// Managed preferences: what a configuration profile manages,
    /// for every account or one, is refused to every session on macOS.
    #[test]
    fn macos_managed_preferences_are_places() {
        let mac = Platform::MacOs;
        for path in ["/Library/Managed Preferences/com.google.Chrome.plist", "/Library/Managed Preferences/dev/org.mozilla.firefox.plist"] {
            refused_to_every_session(mac, path);
        }
        for path in ["/Library/Managed Preferences", "/Library/Preferences/com.google.Chrome.plist", "/Users/e2/Library/Managed Preferences/x.plist"] {
            assert!(planted_on(mac, path).is_none(), "{path}");
        }
        assert!(holds_planted_on(mac, "/Library/Managed Preferences").is_some());
        assert!(holds_planted_on(mac, "/Library/Managed Preferences/dev").is_some());
    }

    /// The loader's preloads and its folder of library folders are
    /// refused to every session; its list of them and its cache are no
    /// places for now.
    #[test]
    fn linux_loader_configuration_is_a_place() {
        for path in ["/etc/ld.so.preload", "/etc/ld.so.conf.d/x.conf"] {
            refused_to_every_session(Platform::Linux, path);
        }
        for path in ["/etc/ld.so.conf", "/etc/ld.so.cache", "/etc/ld.so.cache~", "/etc/ld.so.conf.bak", "/home/dev/etc/ld.so.conf", "/private/etc/ld.so.conf"] {
            assert!(planted_on(Platform::Linux, path).is_none(), "{path}");
        }
        assert!(planted_on(Platform::MacOs, "/etc/ld.so.conf").is_none(), "Linux's alone");
    }

    /// Kernel modules, DKMS's builds and hooks, and initramfs-tools'
    /// and dracut's hooks and settings are refused to every session, by
    /// their place alone where their trees are large, so the start's walk
    /// never goes into the modules, DKMS's trees, a kernel's headers or
    /// dracut's modules, while the walk of a folder a session puts in
    /// place goes into them all.
    #[test]
    fn linux_kernel_modules_and_boot_image_hooks_are_places() {
        let linux = Platform::Linux;
        for path in [
            "/lib/modules/6.8.0-31-generic/kernel/drivers/x.ko",
            "/usr/lib/modules/6.8.0-31-generic/modules.dep",
            "/usr/lib/modules/6.8.0-31-generic",
            "/usr/src/vboxhost-7.0.0/dkms.conf",
            "/var/lib/dkms/vboxhost/7.0.0/source/dkms.conf",
            "/var/lib/dkms",
            "/etc/dkms/framework.conf",
            "/etc/dkms/framework.conf.d/x.conf",
            "/etc/initramfs-tools/hooks/x",
            "/etc/initramfs-tools/initramfs.conf",
            "/etc/initramfs-tools",
            "/usr/share/initramfs-tools/hooks/x",
            "/usr/share/initramfs-tools/scripts/init-top/x",
            "/etc/dracut.conf",
            "/etc/dracut.conf.d/x.conf",
            "/usr/lib/dracut/dracut.conf.d/x.conf",
            "/usr/lib/dracut/modules.d/90x/module-setup.sh",
            "/etc/depmod.d/x.conf",
        ] {
            refused_to_every_session(linux, path);
        }
        for path in [
            "/usr/src/linux-headers-6.8.0-31/Makefile",
            "/usr/src/dkms.conf",
            "/etc/dkms/other.conf",
            "/usr/share/initramfs-tools/conf.d/x",
            "/usr/lib/dracut/dracut-functions.sh",
            "/etc/dracut.conf.bak",
            "/var/lib/dkmsx/x",
            "/home/dev/lib/modules/x.ko",
        ] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for folder in ["/usr/src", "/usr/src/vboxhost-7.0.0", "/etc/dkms", "/usr/share/initramfs-tools", "/etc/dracut.conf.d", "/usr/lib/dracut", "/etc/depmod.d", "/var/lib"] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder}");
        }
        for folder in [
            "/lib/modules",
            "/usr/lib/modules/6.8.0-31-generic",
            "/var/lib/dkms",
            "/var/lib/dkms/vboxhost",
            "/etc/initramfs-tools",
            "/usr/share/initramfs-tools/hooks",
            "/usr/lib/dracut/modules.d",
            "/usr/src/linux-headers-6.8.0-31/include",
        ] {
            assert!(holds_planted_on(linux, folder).is_none(), "{folder} is not walked");
        }
        for folder in [
            "/lib/modules",
            "/usr/lib/modules/6.8.0-31-generic/kernel/drivers",
            "/var/lib/dkms/vboxhost/7.0.0/source",
            "/etc/initramfs-tools/scripts/init-top",
            "/usr/share/initramfs-tools/hooks",
            "/usr/lib/dracut/modules.d/90x",
            "/usr/src/vboxhost-7.0.0",
        ] {
            assert!(hold_descends_on(linux, folder), "{folder} is held whole");
        }
        for folder in ["/usr/src/linux-headers-6.8.0-31/include", "/usr/share/doc", "/usr/lib/x86_64-linux-gnu"] {
            assert!(!hold_descends_on(linux, folder), "{folder}");
        }
    }

    /// What the machine starts from is refused to every session, root's own
    /// among them; a project's own `boot` goes on.
    #[test]
    fn linux_boot_files_are_places() {
        let linux = Platform::Linux;
        for path in ["/boot/vmlinuz-6.8.0-31-generic", "/boot/initrd.img-6.8.0-31-generic.new", "/boot/grub/grub.cfg", "/boot/efi/EFI/ubuntu/shimx64.efi", "/boot/loader/entries/x.conf"] {
            refused_to_every_session(linux, path);
        }
        for path in ["/boot", "/bootx/grub.cfg", "/home/dev/app/boot/grub/grub.cfg", "/usr/share/boot/x"] {
            assert!(planted_on(linux, path).is_none(), "{path}");
        }
        for folder in ["/boot", "/boot/efi/EFI"] {
            assert!(holds_planted_on(linux, folder).is_some(), "{folder}");
        }
        assert!(planted_on(Platform::MacOs, "/boot/x").is_none(), "Linux's alone");
    }

    fn signed(signing_id: &'static str, team_id: &'static str) -> Code<'static> {
        Code { signing_id: Some(signing_id), team_id: Some(team_id), ..claude_code() }
    }

    /// The owner's session kind and its own program, as Guard knows it.
    fn own(o: Owner) -> (AgentKind, Code<'static>) {
        match o {
            Owner::Signed(Credential::ClaudeLogin) => (AgentKind::ClaudeCode, claude_code()),
            Owner::Signed(Credential::CodexLogin) => (AgentKind::Codex, signed("codex", "2DC432GLL2")),
            Owner::Signed(Credential::CopilotCliLogin) => (AgentKind::CopilotCli, signed("copilot", "VEKTX9H2N7")),
            Owner::Signed(Credential::OpenCodeLogin) => (AgentKind::OpenCode, signed("opencode", "5NZ4Q7NXJ4")),
            Owner::Script(kind) => (kind, Code { agent_own: true, ..Code::UNKNOWN }),
            Owner::Signed(c) => panic!("no owner for {c:?}"),
        }
    }

    const APP: &str = "/Users/e2/work/app";

    /// Each agent place at its home or in the project `APP`, as a folder.
    fn place_folders() -> Vec<(AgentPlace, String)> {
        AGENT_PLACES.iter().map(|p| (*p, format!("{}/{}", if p.project { APP } else { "/Users/e2" }, p.at))).collect()
    }

    const SCRIPTS: [AgentKind; 3] = [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest];

    /// Every agent place and what lies in it are known, with the place's
    /// owner, a home's global and a project's project-relative; the place
    /// itself, as a plain file, is not.
    #[test]
    fn every_agent_place_is_known_with_its_owner() {
        assert_eq!(AGENT_PLACES.iter().filter(|p| p.project).count(), 26);
        for (p, folder) in place_folders() {
            for file in [format!("{folder}/x"), format!("{folder}/pdf/SKILL.md"), format!("{folder}/m/p/1.0.0/hooks/hooks.json")] {
                let got = planted(&file).unwrap_or_else(|| panic!("{file}"));
                assert_eq!((got.what, got.project_relative, got.owner, got.loaded), (p.loads.what(), p.project, Some(p.owner), true), "{file}");
                assert!(!got.on_path && !got.installed && !got.state, "{file}");
            }
            assert_eq!(planted(&folder), None, "{folder}");
            for f in [folder.clone(), format!("{folder}/pdf")] {
                let held = holds_planted(&f).unwrap_or_else(|| panic!("{f}"));
                assert_eq!((held.what, held.project_relative, held.owner), (p.loads.folder(), p.project, Some(p.owner)), "{f}");
            }
            // A block names the place as a folder, and anything in it as a
            // file of it.
            assert_eq!(protected_for(&folder).what, p.loads.folder(), "{folder}");
            assert_eq!(protected_for(&format!("{folder}/pdf")).what, p.loads.what(), "{folder}");
            assert!(program_folder(&folder).is_none() && !installed_code(&folder), "{folder}");
        }
        // However it is spelt, and in a project anywhere.
        assert_eq!(planted("/Users/E2/.Claude/Skills/X/SKILL.md").map(|p| p.what), Some("agent skill"));
        assert_eq!(planted("/private/tmp/x/.github/agents/a.md").map(|p| (p.what, p.project_relative)), Some(("subagent", true)));
    }

    /// Kiro CLI's, Cline's and OpenClaw's settings and instructions: a home's
    /// refused to every agent but their own and every script, a project's
    /// told inside the session's project, and what each agent writes as it
    /// works left alone.
    #[test]
    fn the_settings_of_the_agents_known_by_no_signature_are_their_own() {
        let owner = |s: &AgentSetting| own(s.owner);
        for s in AGENT_SETTINGS {
            let (kind, code) = owner(&s);
            let inside = |root: &str| if s.kept == Kept::File { format!("{root}/{}", s.at) } else { format!("{root}/{}/x.json", s.at) };
            let home = inside("/Users/e2");
            let d = |path: &str, k, c: &Code<'_>, project| {
                let d = decide(path, Some(&tag(k)), c, project);
                (d.would, d.rule)
            };
            assert_eq!(planted(&home).map(|p| (p.what, p.project_relative, p.owner)), Some((s.what, false, Some(s.owner))), "{home}");
            assert_eq!(d(&home, kind, &code, None), (Verdict::Log, Some(RULE)), "{home}: its own agent");
            assert_eq!(d(&home, kind, &Code::UNKNOWN, None), (Verdict::Deny, Some(RULE)), "{home}: another program of its session");
            assert_eq!(d(&home, AgentKind::ClaudeCode, &claude_code(), Some(APP)), (Verdict::Deny, Some(RULE)), "{home}: another agent");
            assert_eq!(d(&home, AgentKind::InstallScript, &code, None), (Verdict::Deny, Some(RULE)), "{home}: a script");
            assert_eq!(decide(&home, None, &code, None).rule, None, "{home}: the developer");
            let project = inside(APP);
            if s.home {
                assert_eq!(planted(&project), None, "{project}");
                continue;
            }
            assert_eq!(d(&project, AgentKind::ClaudeCode, &claude_code(), Some(APP)), (Verdict::Log, Some(RULE)), "{project}: told in its project");
            assert_eq!(d(&project, AgentKind::ClaudeCode, &claude_code(), Some("/Users/e2/work/other")), (Verdict::Deny, Some(RULE)), "{project}");
            assert_eq!(d(&project, AgentKind::InstallScript, &code, Some(APP)), (Verdict::Deny, Some(RULE)), "{project}: a script");
            if s.kept != Kept::File {
                let folder = format!("{APP}/{}", s.at);
                assert_eq!(holds_planted(&folder).map(|p| (p.project_relative, p.owner)), Some((true, Some(s.owner))), "{folder}");
            }
        }
        for path in [
            "/Users/e2/.kiro/sessions/cli/1.jsonl",
            "/Users/e2/work/app/.kiro/specs/login/design.md",
            "/Users/e2/.cline/data/tasks/1/ui_messages.json",
            "/Users/e2/.openclaw/workspace/AGENTS.md",
            "/Users/e2/.openclaw/workspace/notes/2026.md",
            "/Users/e2/.openclaw/agents/main/sessions/1.jsonl",
            "/Users/e2/work/app/openclaw/openclaw.json",
            "/Users/e2/work/app/cline/settings.json",
        ] {
            assert_eq!(decide(path, Some(&tag(AgentKind::ClaudeCode)), &claude_code(), Some(APP)).rule, None, "{path}");
        }
    }

    /// OpenCode's and Copilot CLI's own installers put the program where a
    /// session may write it, told, since OpenCode updates itself so; no
    /// other agent's program, folder or name is one.
    #[test]
    fn a_program_the_agents_own_installer_puts_in_a_home_is_told_of() {
        let (opencode, copilot) = ("/home/dev/.opencode/bin/opencode", "/home/dev/.local/bin/copilot");
        assert!(agent_program_told_on_linux(AgentKind::OpenCode, opencode) && agent_program_told_on_linux(AgentKind::CopilotCli, copilot));
        assert!(agent_program_told_on_linux(AgentKind::OpenCode, "/root/.opencode/bin/opencode"));
        for (kind, path) in [
            (AgentKind::CopilotCli, opencode),
            (AgentKind::OpenCode, copilot),
            (AgentKind::OpenCode, "/home/dev/work/.opencode/bin/opencode"),
            (AgentKind::OpenCode, "/home/dev/.local/bin/opencode"),
            (AgentKind::CopilotCli, "/usr/local/bin/copilot"),
            (AgentKind::ClaudeCode, "/home/dev/.local/bin/claude"),
        ] {
            assert!(!agent_program_told_on_linux(kind, path), "{path}");
        }
        for path in [opencode, copilot] {
            let d = |kind| decide_on(Platform::Linux, path, Some(&tag(kind)), &Code::UNKNOWN, None).would;
            assert_eq!((d(AgentKind::OpenCode), d(AgentKind::InstallScript)), (Verdict::Log, Verdict::Deny), "{path}");
        }
    }

    /// The agents' npm packages that carry another's name before their
    /// platform, and Homebrew's copies, are the agents' own on Linux.
    #[test]
    fn the_newer_agents_programs_are_known_where_they_are_kept_on_linux() {
        for (path, kind) in [
            ("/home/dev/.nvm/versions/node/v24.1.0/lib/node_modules/cline/bin/.cline", AgentKind::Cline),
            ("/usr/lib/node_modules/@cline/cli-linux-arm64/bin/cline", AgentKind::Cline),
            ("/usr/local/lib/node_modules/openclaw/openclaw.mjs", AgentKind::OpenClaw),
            ("/usr/local/lib/node_modules/@opencode/cli-linux-x64/bin/opencode", AgentKind::OpenCode),
            ("/usr/local/lib/node_modules/@github/copilot-linuxmusl-x64/copilot", AgentKind::CopilotCli),
            ("/home/linuxbrew/.linuxbrew/Caskroom/copilot-cli/1.0.129/copilot", AgentKind::CopilotCli),
            ("/home/linuxbrew/.linuxbrew/Cellar/opencode/2.5.1/bin/opencode", AgentKind::OpenCode),
        ] {
            assert_eq!(agent_program_on_linux(path).map(|p| p.kind), Some(kind), "{path}");
            assert_eq!(decide_on(Platform::Linux, path, Some(&tag(AgentKind::ClaudeCode)), &Code::UNKNOWN, None).would, Verdict::Deny, "{path}");
        }
        for path in [
            "/home/dev/work/cline/bin/cline",
            "/home/dev/work/node_modules/cline/bin/cline",
            "/home/dev/openclaw/dist/entry.js",
            "/usr/local/lib/node_modules/cline-tools/bin/cline",
            "/home/linuxbrew/.linuxbrew/Cellar/opencode-tools/1.0/bin/opencode",
        ] {
            assert_eq!(agent_program_on_linux(path), None, "{path}");
        }
    }

    /// A script, and the self-test, are refused every agent place, inside
    /// its own project too, whoever's program writes it.
    #[test]
    fn every_agent_place_is_refused_to_a_script() {
        for (p, folder) in place_folders() {
            let path = format!("{folder}/pdf/SKILL.md");
            let (_, code) = own(p.owner);
            for kind in SCRIPTS {
                for project in [Some(APP), None] {
                    let d = decide(&path, Some(&tag(kind)), &code, project);
                    assert_eq!(
                        (d.would, d.rule, d.reason),
                        (Verdict::Deny, Some(RULE), "an agent's skill, command, subagent or plugin written from a script's session"),
                        "{kind:?} {path}"
                    );
                }
            }
            assert_eq!(decide(&path, None, &code, Some(APP)).rule, None, "the developer's own: {path}");
        }
    }

    /// Another agent, or the owner's session through any other program, is
    /// refused a home's places everywhere and a project's outside its own
    /// project; inside it a project's are told.
    #[test]
    fn every_agent_place_is_refused_to_another_agent_and_a_projects_told_inside_its_project() {
        for (p, folder) in place_folders() {
            let path = format!("{folder}/pdf/SKILL.md");
            let (owner_kind, _) = own(p.owner);
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CursorAgent, owner_kind] {
                let t = tag(kind);
                for project in [Some("/Users/e2/work/other"), None] {
                    let d = decide(&path, Some(&t), &Code::UNKNOWN, project);
                    assert_eq!(
                        (d.would, d.rule, d.reason),
                        (Verdict::Deny, Some(RULE), "an agent's skill, command, subagent or plugin written from an agent session"),
                        "{kind:?} {path}"
                    );
                }
                let d = decide(&path, Some(&t), &Code::UNKNOWN, Some(APP));
                if p.project {
                    assert_eq!(
                        (d.would, d.rule, d.reason),
                        (Verdict::Log, Some(RULE), "an agent's skills, commands, subagents or plugins written inside the session's project"),
                        "{kind:?} {path}"
                    );
                } else {
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path}");
                    // Even when the session's project is the place itself.
                    assert_eq!(decide(&path, Some(&t), &Code::UNKNOWN, Some(&folder)).would, Verdict::Deny, "{kind:?} {path}");
                }
            }
        }
    }

    /// The owner's own program writing its own place, anywhere, is let
    /// through and told; it is no owner of another agent's place, nor of a
    /// place it only loads.
    #[test]
    fn the_owning_agent_is_told_of_its_own_places() {
        let told = (Verdict::Log, Some(RULE), "the agent's own skills, commands, subagents or plugins, written by the agent itself");
        for (p, folder) in place_folders() {
            let (kind, code) = own(p.owner);
            for path in [format!("{folder}/pdf/SKILL.md"), format!("{folder}/m/p/1.0.0/.mcp.json")] {
                for project in [None, Some("/Users/e2/work/other"), Some(APP)] {
                    let d = decide(&path, Some(&tag(kind)), &code, project);
                    assert_eq!((d.would, d.rule, d.reason), told, "{kind:?} {path}");
                }
            }
            // Another place's owner is no owner of this one.
            for other in AGENT_PLACES.iter().filter(|o| o.owner != p.owner) {
                let (kind, code) = own(other.owner);
                let d = decide(&format!("{folder}/pdf/SKILL.md"), Some(&tag(kind)), &code, None);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} at {folder}");
            }
        }
        // A signed owner is known by its signature, which must be trusted.
        let path = "/Users/e2/.claude/plugins/cache/m/p/1.0.0/hooks/hooks.json";
        let agent = tag(AgentKind::ClaudeCode);
        for code in [
            Code { cs_flags: crate::CS_VALID | crate::CS_DEBUGGED, ..claude_code() },
            Code { dyld_env: true, ..claude_code() },
            Code { team_id: Some("XXXXXXXXXX"), ..claude_code() },
        ] {
            assert_eq!(decide(path, Some(&agent), &code, None).would, Verdict::Deny, "{code:?}");
        }
        // An owner that is a script, by being its own session's agent
        // process: not in another agent's session, not any other process in
        // its own, and not one started with a `DYLD_` variable.
        let path = "/Users/e2/.gemini/extensions/ext/gemini-extension.json";
        let gemini = Code { agent_own: true, ..Code::UNKNOWN };
        assert_eq!(decide(path, Some(&tag(AgentKind::GeminiCli)), &gemini, None).would, Verdict::Log);
        assert_eq!(decide(path, Some(&tag(AgentKind::CursorAgent)), &gemini, None).would, Verdict::Deny);
        assert_eq!(decide(path, Some(&tag(AgentKind::GeminiCli)), &Code::UNKNOWN, None).would, Verdict::Deny);
        assert_eq!(decide(path, Some(&tag(AgentKind::GeminiCli)), &Code { dyld_env: true, ..gemini }, None).would, Verdict::Deny);
        // Places several agents load: `.agents/skills` and `.codex/skills`
        // are Codex's, `.claude/skills` Claude Code's; Cursor's agent, Gemini
        // CLI and Copilot CLI load them and own none.
        let cursor = (AgentKind::CursorAgent, Code { agent_own: true, ..Code::UNKNOWN });
        let gemini = (AgentKind::GeminiCli, Code { agent_own: true, ..Code::UNKNOWN });
        let copilot = (AgentKind::CopilotCli, signed("copilot", "VEKTX9H2N7"));
        let codex = (AgentKind::Codex, signed("codex", "2DC432GLL2"));
        for (path, owner) in [
            ("/Users/e2/.agents/skills/s/SKILL.md", &codex),
            ("/Users/e2/work/other/.agents/skills/s/SKILL.md", &codex),
            ("/Users/e2/.codex/skills/.system/s/SKILL.md", &codex),
            ("/Users/e2/work/other/.codex/skills/s/SKILL.md", &codex),
            ("/Users/e2/work/other/.claude/skills/s/SKILL.md", &(AgentKind::ClaudeCode, claude_code())),
        ] {
            assert_eq!(decide(path, Some(&tag(owner.0)), &owner.1, None).would, Verdict::Log, "{path}");
            for (kind, code) in [&cursor, &gemini, &copilot] {
                assert_eq!(decide(path, Some(&tag(*kind)), code, None).would, Verdict::Deny, "{kind:?} {path}");
            }
        }
    }

    /// The owner's own writes are told once by their place, the agent
    /// place's folder wherever in it they land: a home's in its home, a
    /// project's where it lies, the outermost when one is inside another.
    /// Refusals, and another agent's told write inside its project, are told
    /// at every write; programs on the PATH stay told by their folder.
    #[test]
    fn the_owners_own_writes_are_told_once_by_their_place() {
        for (p, folder) in place_folders() {
            let want = Some(folder.to_lowercase());
            let (kind, code) = own(p.owner);
            let other = tag(if kind == AgentKind::Codex { AgentKind::ClaudeCode } else { AgentKind::Codex });
            for at in [folder.clone(), format!("{folder}/pdf"), format!("{folder}/pdf/SKILL.md"), format!("{folder}/m/p/1.0.0/hooks/hooks.json")] {
                assert_eq!(agent_place(&at), want, "{at}");
                let d = decide_put(&at, true, Some(&tag(kind)), &code, None);
                assert_eq!((d.would, told_once_by(&at, &d)), (Verdict::Log, want.clone()), "the owner: {at}");
                let d = decide_put(&at, true, Some(&other), &Code::UNKNOWN, Some(APP));
                assert_eq!(told_once_by(&at, &d), None, "another agent: {at}");
                let d = decide_put(&at, true, Some(&tag(AgentKind::InstallScript)), &code, Some(APP));
                assert_eq!((d.would, told_once_by(&at, &d)), (Verdict::Deny, None), "a script: {at}");
            }
        }
        // However it is spelt; the outermost of two; two projects, two places.
        assert_eq!(agent_place("/Users/E2/.Claude/Plugins/cache/x").as_deref(), Some("/users/e2/.claude/plugins"));
        assert_eq!(agent_place("/Users/e2/w/.claude/skills/a/.claude/skills/b").as_deref(), Some("/users/e2/w/.claude/skills"));
        assert_ne!(agent_place("/Users/e2/a/.claude/skills/s"), agent_place("/Users/e2/b/.claude/skills/s"));
        assert_eq!(agent_place_on(Platform::Linux, "/home/dev/.gemini/extensions/e/x").as_deref(), Some("/home/dev/.gemini/extensions"));
        // No place: above one, beside one, or a project's inside a home
        // folder's agent folder.
        for at in [
            "/Users/e2/.claude",
            "/Users/e2/.claude/settings.json",
            "/Users/e2/.claude/skillsx/a",
            "/Users/e2/.codex/.tmp/plugins-clone/.agents/skills/s/SKILL.md",
            "/Users/e2/work/app/.claude",
            "/opt/homebrew/bin/x",
        ] {
            assert_eq!(agent_place(at), None, "{at}");
        }
        // Claude Code's own save of a project's permission choices is told by
        // the file, no one else's write of it is, and no other settings file.
        let app = |n: &str| format!("{APP}/.claude/{n}");
        let would = |p: &str, kind, code: &Code<'_>| {
            let d = decide_put(p, false, Some(&tag(kind)), code, Some(APP));
            (d.would, told_once_by(p, &d))
        };
        let choices = app("settings.local.json");
        for (kind, code) in [(AgentKind::Codex, Code::UNKNOWN), (AgentKind::ClaudeCode, Code::UNKNOWN)] {
            assert_eq!(would(&choices, kind, &code), (Verdict::Log, None), "{kind:?}");
        }
        assert_eq!(would(&choices, AgentKind::InstallScript, &claude_code()), (Verdict::Deny, None));
        for p in [app("settings.json"), app("x/settings.local.json"), format!("{APP}/.mcp.json")] {
            assert_eq!(would(&p, AgentKind::ClaudeCode, &claude_code()).1, None, "{p}");
        }
        assert_eq!(would(&choices, AgentKind::ClaudeCode, &claude_code()), (Verdict::Log, Some(choices.to_lowercase())));
        assert_ne!(told_once_by(&app("sub/.claude/settings.local.json"), &Decision { would: Verdict::Log, rule: Some(RULE), reason: OWN_SETTINGS }), Some(choices.to_lowercase()));
        // The owner's own settings are told at every write, and programs on
        // the PATH by their folder.
        let settings = "/Users/e2/.claude/settings.json";
        let d = decide(settings, Some(&tag(AgentKind::ClaudeCode)), &claude_code(), None);
        assert_eq!((d.would, told_once_by(settings, &d)), (Verdict::Log, None));
        let d = decide("/opt/homebrew/bin/x", Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, None);
        assert_eq!(told_once_by("/opt/homebrew/bin/x", &d).as_deref(), Some("/opt/homebrew/bin"));
        assert_eq!(told_once_by("/opt/homebrew/bin/x", &NOT_PLANTED), None);
    }

    /// A folder or symbolic link put at an agent place, in one or above
    /// one, is judged as a write to what it would hold: refused to a script,
    /// to another agent outside its project, told inside it for a
    /// project's, and told for the owner.
    #[test]
    fn a_folder_or_link_put_at_an_agent_place_is_judged() {
        for (p, folder) in place_folders() {
            let (kind, code) = own(p.owner);
            for at in [folder.clone(), format!("{folder}/pdf")] {
                let d = decide_put(&at, true, Some(&tag(AgentKind::InstallScript)), &code, Some(APP));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "script: {at}");
                let other = tag(if kind == AgentKind::Codex { AgentKind::ClaudeCode } else { AgentKind::Codex });
                let d = decide_put(&at, true, Some(&other), &Code::UNKNOWN, Some(APP));
                assert_eq!((d.would, d.rule), (if p.project { Verdict::Log } else { Verdict::Deny }, Some(RULE)), "another agent: {at}");
                assert_eq!(decide_put(&at, true, Some(&other), &Code::UNKNOWN, None).would, Verdict::Deny, "another agent: {at}");
                assert_eq!(decide_put(&at, true, Some(&tag(kind)), &code, None).would, Verdict::Log, "the owner: {at}");
                assert_eq!(decide_put(&at, true, None, &code, Some(APP)).rule, None, "the developer's own: {at}");
            }
            // A plain file at the place's own name puts nothing in place.
            assert_eq!(decide_put(&folder, false, Some(&tag(AgentKind::InstallScript)), &Code::UNKNOWN, Some(APP)), NOT_PLANTED, "{folder}");
            assert!(places(&folder, true) && !places(&folder, false), "{folder}");
        }
        for (at, what, project) in [
            ("/Users/e2/.agents", LOADS_ABOVE, false),
            ("/Users/e2/.copilot", LOADS_ABOVE, false),
            ("/Users/e2/.gemini", LOADS_ABOVE, false),
            ("/Users/e2/.config/opencode", LOADS_ABOVE, false),
            ("/Users/e2/.cursor", SETTINGS_FOLDER, false),
            ("/Users/e2/.claude", SETTINGS_FOLDER, false),
            ("/Users/e2/.codex", SETTINGS_FOLDER, false),
            ("/Users/e2/.config", ABOVE, false),
            ("/Users/e2/work/app/.agents", LOADS_ABOVE, true),
            ("/Users/e2/work/app/.opencode", LOADS_ABOVE, true),
            ("/Users/e2/work/app/.codex", LOADS_ABOVE, true),
            ("/Users/e2/work/app/.claude", SETTINGS_FOLDER, true),
            ("/Users/e2/work/app/.gemini", SETTINGS_FOLDER, true),
            ("/Users/e2/work/app/.github", GITHUB_FOLDER, true),
        ] {
            assert_eq!(holds_planted(at).map(|p| (p.what, p.project_relative)), Some((what, project)), "{at}");
            assert_eq!(decide_put(at, true, Some(&tag(AgentKind::InstallScript)), &Code::UNKNOWN, Some(APP)).would, Verdict::Deny, "script: {at}");
            let want = if project { Verdict::Log } else { Verdict::Deny };
            assert_eq!(decide_put(at, true, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, Some(APP)).would, want, "agent: {at}");
            let elsewhere = at.replace("/work/app/", "/work/other/");
            assert_eq!(decide_put(&elsewhere, true, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, Some(APP)).would, Verdict::Deny, "{elsewhere}");
        }
    }

    /// A file in an agent place is that place's whatever its name: a
    /// plugin's own settings and hooks are the plugin's, so its owner
    /// installing it is told, where before an MCP file anywhere was refused
    /// to it outside its project.
    #[test]
    fn a_file_in_an_agent_place_is_that_places_whatever_its_name() {
        for (path, what) in [
            ("/Users/e2/.claude/plugins/cache/m/p/1.0.0/.mcp.json", PLUGIN),
            ("/Users/e2/.claude/plugins/cache/m/p/1.0.0/.claude/settings.json", PLUGIN),
            ("/Users/e2/.claude/skills/s/.git/hooks/pre-commit", SKILL),
        ] {
            assert_eq!(planted(path).map(|p| (p.what, p.project_relative, p.owner)), Some((what, false, Some(CLAUDE))), "{path}");
            assert_eq!(decide(path, Some(&tag(AgentKind::ClaudeCode)), &claude_code(), None).would, Verdict::Log, "{path}");
            assert_eq!(decide(path, Some(&tag(AgentKind::Codex)), &Code::UNKNOWN, Some(path)).would, Verdict::Deny, "{path}");
        }
        // Outside the places, the file's own kind stands.
        assert_eq!(planted("/Users/e2/work/app/.mcp.json").map(|p| p.what), Some(SETTINGS));
        assert_eq!(planted("/Users/e2/work/app/.claude/settings.json").map(|p| p.what), Some(SETTINGS));
    }

    /// Neighbours with names like the places' are no one's, and a
    /// project's places are not looked for inside a home folder's agent
    /// folders, where git clones Codex's plugins; a file there named as
    /// another rule names it keeps that rule.
    #[test]
    fn neighbours_of_the_agent_places_are_untouched() {
        let script = tag(AgentKind::InstallScript);
        let clone = "/Users/e2/.codex/.tmp/plugins-clone-6iNBQK";
        let (in_clone, nested) = (format!("{clone}/.agents/skills/plugin-creator/SKILL.md"), format!("{clone}/plugins/x/.claude/skills/y/SKILL.md"));
        let (clone_agents, clone_skills) = (format!("{clone}/.agents"), format!("{clone}/.agents/skills"));
        for path in [
            "/Users/e2/.claude/skills.bak/x/SKILL.md",
            "/Users/e2/.claude/skill/x/SKILL.md",
            "/Users/e2/.claude/agents.json",
            "/Users/e2/.claude/projects/x/skills/y.md",
            "/Users/e2/.agents/skill/x/SKILL.md",
            "/Users/e2/.agentsx/skills/x/SKILL.md",
            "/Users/e2/.codex/prompts.bak/x.md",
            "/Users/e2/.codex/sessions/x.jsonl",
            "/Users/e2/.copilot/installed-plugin/x/plugin.json",
            "/Users/e2/.config/opencodex/skills/x/SKILL.md",
            "/Users/e2/.gemini/extension/x/gemini-extension.json",
            "/Users/e2/work/app/.github/skill/x/SKILL.md",
            "/Users/e2/work/app/.github/agents.json",
            "/Users/e2/work/app/.opencode/plugin/x.ts",
            "/Users/e2/work/app/skills/x/SKILL.md",
            "/Users/e2/work/app/.claude-skills/x/SKILL.md",
            in_clone.as_str(),
            nested.as_str(),
        ] {
            assert_eq!(planted(path), None, "{path}");
            assert_eq!(decide(path, Some(&script), &Code::UNKNOWN, Some(APP)), NOT_PLANTED, "{path}");
            assert_eq!(decide_put(path, true, Some(&script), &Code::UNKNOWN, Some(APP)), NOT_PLANTED, "{path}");
        }
        for folder in [
            "/Users/e2/.claude/skills.bak",
            "/Users/e2/.agentsx",
            "/Users/e2/.config/opencodex",
            "/Users/e2/work/app/.opencodex",
            "/Users/e2/work/app/skills",
            clone_agents.as_str(),
            clone_skills.as_str(),
        ] {
            assert_eq!(holds_planted(folder), None, "{folder}");
        }
        // Elsewhere a clone's `.agents/skills` is a project's, and in the
        // agent folder a file another rule names keeps its rule.
        assert_eq!(planted("/private/tmp/clone/.agents/skills/plugin-creator/SKILL.md").map(|p| p.what), Some(SKILL));
        assert_eq!(planted(&format!("{clone}/.github/workflows/ci.yml")).map(|p| p.what), Some(WORKFLOW));
    }

    /// On Linux the home's places are the same, in `/home/NAME` and
    /// `/root`, and a project's are found in any folder.
    #[test]
    fn linux_agent_places() {
        let linux = |p| planted_on(Platform::Linux, p).map(|x| (x.what, x.project_relative));
        for (path, want) in [
            ("/home/dev/.claude/skills/x/SKILL.md", (SKILL, false)),
            ("/root/.config/opencode/plugins/x.ts", (PLUGIN, false)),
            ("/home/dev/.copilot/installed-plugins/m/p/plugin.json", (PLUGIN, false)),
            ("/home/dev/.agents/skills/x/SKILL.md", (SKILL, false)),
            ("/home/dev/work/app/.opencode/agents/x.md", (SUBAGENT, true)),
            ("/home/dev/work/app/.gemini/commands/x.toml", (COMMAND, true)),
        ] {
            assert_eq!(linux(path), Some(want), "{path}");
        }
        assert_eq!(linux("/home/dev/.codex/.tmp/c/.agents/skills/x/SKILL.md"), None);
        let holds = |p| holds_planted_on(Platform::Linux, p).map(|x| x.what);
        assert_eq!(holds("/home/dev/.copilot"), Some(LOADS_ABOVE));
        assert_eq!(holds("/root/.claude/plugins"), Some(PLUGIN_FOLDER));
        let gemini = Code { agent_own: true, ..Code::UNKNOWN };
        let d = |kind, code: &Code<'_>| decide_on(Platform::Linux, "/home/dev/.gemini/skills/x/SKILL.md", Some(&tag(kind)), code, None).would;
        assert_eq!(d(AgentKind::GeminiCli, &gemini), Verdict::Log);
        assert_eq!(d(AgentKind::InstallScript, &gemini), Verdict::Deny);
        assert_eq!(d(AgentKind::Codex, &Code::UNKNOWN), Verdict::Deny);
    }

    /// The administrator's settings a root session could change to take or
    /// blind the machine, each with its kind.
    const ADMIN_SETTINGS: [(&str, &str); 37] = [
        ("/etc/sudoers", SUDO_SETTINGS),
        ("/etc/ssh/sshd_config", SSH_SYSTEM),
        ("/etc/ssh/sshd_config.d/10-x.conf", SSH_SYSTEM),
        ("/etc/ssh/ssh_config", SSH_SYSTEM),
        ("/etc/ssh/ssh_config.d/10-x.conf", SSH_SYSTEM),
        ("/etc/ssh/sshrc", SSH_SYSTEM),
        ("/usr/local/share/ca-certificates/x.crt", TRUST_SOURCE),
        ("/etc/pki/ca-trust/source/anchors/x.pem", TRUST_SOURCE),
        ("/etc/systemd/logind.conf", POWER_SETTINGS),
        ("/etc/systemd/logind.conf.d/x.conf", POWER_SETTINGS),
        ("/etc/systemd/sleep.conf", POWER_SETTINGS),
        ("/etc/systemd/sleep.conf.d/x.conf", POWER_SETTINGS),
        ("/etc/audit/auditd.conf", SECURITY_TOOL),
        ("/etc/audit/rules.d/audit.rules", SECURITY_TOOL),
        ("/etc/audit/audit.rules", SECURITY_TOOL),
        ("/etc/selinux/config", SECURITY_TOOL),
        ("/etc/apparmor.d/disable/usr.sbin.x", SECURITY_TOOL),
        ("/etc/apparmor.d/force-complain/usr.sbin.x", SECURITY_TOOL),
        ("/etc/sysctl.conf", SECURITY_TOOL),
        ("/etc/sysctl.d/99-x.conf", SECURITY_TOOL),
        ("/etc/rsyslog.conf", SECURITY_TOOL),
        ("/etc/rsyslog.d/50-x.conf", SECURITY_TOOL),
        ("/etc/fail2ban/jail.local", SECURITY_TOOL),
        ("/etc/fail2ban/jail.d/x.conf", SECURITY_TOOL),
        ("/etc/ufw/user.rules", FIREWALL),
        ("/etc/nftables.conf", FIREWALL),
        ("/etc/iptables/rules.v4", FIREWALL),
        ("/etc/firewalld/zones/public.xml", FIREWALL),
        ("/etc/firewalld/firewalld.conf", FIREWALL),
        ("/etc/sysconfig/iptables", FIREWALL),
        ("/etc/aliases", MAIL_TRANSPORT),
        ("/etc/postfix/main.cf", MAIL_TRANSPORT),
        ("/etc/postfix/master.cf", MAIL_TRANSPORT),
        ("/etc/exim4/exim4.conf", MAIL_TRANSPORT),
        ("/etc/exim4/exim4.conf.template", MAIL_TRANSPORT),
        ("/etc/exim4/conf.d/main/01_x", MAIL_TRANSPORT),
        ("/etc/exim4/conf.d/acl", MAIL_TRANSPORT),
    ];

    /// Next to them, and not places: what packages and the update tools
    /// write, the account files, a neighbour's name, other platforms' paths,
    /// R-101's own files and a webroot inside a project.
    const NOT_SETTINGS: [&str; 33] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/certs/x.pem",
        "/usr/share/ca-certificates/x.crt",
        "/etc/ca-certificates.conf",
        "/usr/local/share/ca-certificates",
        "/usr/local/share/x.crt",
        "/etc/pki/ca-trust/extracted/pem/x.pem",
        "/etc/pki/ca-trust/source/x.pem",
        "/etc/passwd",
        "/etc/group",
        "/etc/gshadow",
        "/etc/systemd/journald.conf",
        "/etc/systemd/resolved.conf",
        "/etc/sudoers.bak",
        "/etc/ssh/moduli",
        "/etc/ssh/ssh_host_rsa_key",
        "/etc/ssh/sshd_config.bak",
        "/etc/ssh/sshd_config.d",
        "/etc/ssh/ssh_known_hosts",
        "/etc/audit/audit.log",
        "/etc/audit/plugins.d/x.conf",
        "/etc/rsyslog.d",
        "/etc/ufw/applications.d/x/y",
        "/etc/postfix/main.cf.bak",
        "/etc/postfix/sasl_passwd",
        "/etc/exim4/update-exim4.conf.conf",
        "/etc/aliases.db",
        "/var/log/syslog",
        "/var/log/audit/audit.log",
        "/etc/hosts",
        "/home/dev/etc/sudoers",
        "/home/dev/project/www/index.php",
        "/usr/local/etc/sudoers",
    ];

    /// What a Linux mail server runs or hands mail to is refused to a session
    /// that is root and left to the developer: Postfix's settings, each of its
    /// tables and what `postmap` makes of one, Exim's and the aliases.
    #[test]
    fn a_mail_servers_settings_and_tables_are_refused_to_a_session() {
        let tables = POSTFIX_TABLES.iter().flat_map(|t| ["", ".db", ".lmdb", ".cdb", ".dir", ".pag"].map(|end| format!("/etc/postfix/{t}{end}")));
        for path in ["/etc/postfix/main.cf", "/etc/postfix/master.cf", "/etc/aliases", "/etc/exim4/conf.d/router/01_x", "/etc/exim4/exim4.conf.template"].map(String::from).into_iter().chain(tables) {
            assert_eq!(planted_on(Platform::Linux, &path).map(|p| p.what), Some(MAIL_TRANSPORT), "{path}");
            for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
                let tag = AgentTag { kind, session: "7.1".into(), root_token: model::ProcessToken::for_test(7, 1), outer: None };
                let would = |who| decide_on(Platform::Linux, &path, who, &Code::UNKNOWN, Some("/work/app")).would;
                assert_eq!((would(Some(&tag)), would(None)), (Verdict::Deny, Verdict::Allow), "{path} {kind:?}");
            }
        }
        for path in ["/etc/postfix/transport.bak", "/etc/postfix/transportdb", "/etc/postfix/db", "/etc/postfix/main.cf.db", "/etc/postfix/transport/db"] {
            assert_eq!(planted_on(Platform::Linux, path), None, "{path}");
        }
    }

    #[test]
    fn the_administrators_settings_are_places_of_their_kinds() {
        let linux = Platform::Linux;
        for (path, kind) in ADMIN_SETTINGS {
            let p = planted_on(linux, path).unwrap_or_else(|| panic!("{path} is a place"));
            assert_eq!((p.what, p.late_session_only, p.installed, p.on_path), (kind, true, false, false), "{path}");
            assert_eq!(p.reading(), Reading::Runs, "{path}");
        }
        for path in NOT_SETTINGS {
            assert_eq!(planted_on(linux, path), None, "{path}");
        }
        // Case and `..` as every other place reads them; none on macOS.
        assert_eq!(planted_on(linux, "/ETC/Sudoers").map(|p| p.what), Some(SUDO_SETTINGS));
        assert_eq!(planted_on(linux, "/etc/ssh/../sudoers").map(|p| p.what), Some(SUDO_SETTINGS));
        assert_eq!(planted_on(linux, "/etc/sudoers/../ssh/sshd_config").map(|p| p.what), Some(SSH_SYSTEM));
        assert_eq!(planted_on(linux, "/etc/ssh/x/../../sudoers/x"), None);
        for (path, kind) in ADMIN_SETTINGS {
            let on_macos = ([SUDO_SETTINGS, SSH_SYSTEM].contains(&kind) || (kind == MAIL_TRANSPORT && !path.contains("exim4"))).then_some(kind);
            assert_eq!(planted_on(Platform::MacOs, path).map(|p| p.what), on_macos, "{path}");
        }
        assert_eq!(planted_on(Platform::MacOs, "/var/www/html/index.php"), None);
    }

    /// The Mac's own settings in `/etc` and the agents' in the system's
    /// `Application Support`, each named here so that none is lost from the
    /// table: refused to every session, left to the developer.
    #[test]
    fn the_macs_own_settings_are_refused_to_every_session() {
        for (path, kind) in [
            ("/etc/pf.conf", FIREWALL),
            ("/etc/pf.anchors/com.example", FIREWALL),
            ("/etc/security/audit_control", SECURITY_TOOL),
            ("/etc/security/audit_user", SECURITY_TOOL),
            ("/etc/security/audit_class", SECURITY_TOOL),
            ("/etc/security/audit_event", SECURITY_TOOL),
            ("/etc/security/audit_warn", SECURITY_TOOL),
            ("/etc/newsyslog.conf", SECURITY_TOOL),
            ("/etc/newsyslog.d/x.conf", SECURITY_TOOL),
            ("/etc/syslog.conf", SECURITY_TOOL),
            ("/etc/asl.conf", SECURITY_TOOL),
            ("/etc/asl/com.example", SECURITY_TOOL),
            ("/etc/aliases", MAIL_TRANSPORT),
            ("/etc/postfix/aliases", MAIL_TRANSPORT),
            ("/etc/postfix/main.cf", MAIL_TRANSPORT),
            ("/etc/postfix/master.cf", MAIL_TRANSPORT),
            ("/etc/crontab", SCHEDULED),
            ("/etc/gitconfig", GIT_CONFIG),
            ("/etc/codex/config.toml", SETTINGS),
            ("/Library/Application Support/GeminiCli/settings.json", SETTINGS),
            ("/Library/Application Support/opencode/opencode.json", SETTINGS),
        ] {
            for path in [path.to_owned(), format!("/private{path}")] {
                if path.starts_with("/private/Library") {
                    continue;
                }
                assert_eq!(planted_on(Platform::MacOs, &path).map(|p| (p.what, p.installed)), Some((kind, false)), "{path}");
                let to = |who: Option<&AgentTag>| decide_on(Platform::MacOs, &path, who, &Code::UNKNOWN, Some("/work/app")).would;
                for who in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript] {
                    assert_eq!(to(Some(&tag(who))), Verdict::Deny, "{path} {who:?}");
                }
                assert_eq!(to(None), Verdict::Allow, "{path}: the developer");
            }
        }
    }

    /// The files an agent reads as its instructions are no script's to write,
    /// in a project or a home, while agents and the developer write them as
    /// ordinary work with nothing told.
    #[test]
    fn a_script_may_not_write_what_an_agent_is_told_to_do() {
        for (on, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev")] {
            let app = format!("{home}/work/app");
            let to = |path: &str, kind: Option<AgentKind>, start: &str| decide_put_on(on, path, false, kind.map(tag).as_ref(), &Code::UNKNOWN, Some(start));
            // A dependency's script starts in the dependency's own folder.
            let dependency = format!("{app}/node_modules/dep");
            for path in [
                format!("{app}/CLAUDE.md"),
                format!("{app}/CLAUDE.local.md"),
                format!("{app}/packages/a/AGENTS.md"),
                format!("{app}/AGENTS.override.md"),
                format!("{app}/.github/AGENTS.md"),
                format!("{app}/GEMINI.md"),
                format!("{app}/.cursorrules"),
                format!("{app}/.windsurfrules"),
                format!("{app}/.claude/rules/style.md"),
                format!("{app}/.kiro/steering/product.md"),
                format!("{app}/.amazonq/rules/style.md"),
                format!("{app}/.cline/rules/style.md"),
                format!("{app}/.clinerules"),
                format!("{app}/.clinerules/style.md"),
                format!("{home}/Documents/Cline/Rules/style.md"),
                format!("{app}/.github/instructions/tests.instructions.md"),
                format!("{home}/.claude/CLAUDE.md"),
                format!("{home}/.claude/rules/style.md"),
                format!("{home}/.codex/AGENTS.md"),
                format!("{home}/.gemini/GEMINI.md"),
                format!("{home}/.config/opencode/AGENTS.md"),
                format!("{home}/.copilot/copilot-instructions.md"),
                format!("{home}/.kiro/steering/product.md"),
                format!("{home}/AGENTS.md"),
            ] {
                for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
                    assert_eq!(to(&path, Some(kind), &dependency), STEERED, "{path} {kind:?}");
                }
                for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::CursorAgent, AgentKind::GeminiCli, AgentKind::SelfTest, AgentKind::CiStep] {
                    let d = to(&path, Some(kind), &app);
                    assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path} {kind:?}: as before");
                }
                assert_eq!(to(&path, None, &app).rule, None, "{path}: the developer");
                assert_eq!(planted_on(on, &path).map(|p| (p.what, p.late_session_only)), Some((INSTRUCTIONS, true)), "{path}");
            }
            // Copilot's in a project are told to an agent.
            let copilot = format!("{app}/.github/copilot-instructions.md");
            assert_eq!((to(&copilot, Some(AgentKind::Codex), &app).would, to(&copilot, Some(AgentKind::InstallScript), &dependency).would), (Verdict::Log, Verdict::Deny));
            // What package managers and builds unpack, and a script's own.
            for path in [
                format!("{dependency}/AGENTS.md"),
                format!("{dependency}/node_modules/inner/CLAUDE.md"),
                format!("{app}/node_modules/other/GEMINI.md"),
                format!("{app}/target/debug/build/x-1/out/src/AGENTS.md"),
                format!("{app}/build/_deps/lib-src/AGENTS.md"),
                format!("{app}/.venv/lib/python3.13/site-packages/x/AGENTS.md"),
                format!("{home}/.cache/pip/x/AGENTS.md"),
                format!("{home}/.cargo/git/checkouts/x/1/AGENTS.md"),
                format!("{home}/.gem/ruby/3.4.0/gems/x-1.2.3/ext/AGENTS.md"),
            ] {
                assert_ne!(to(&path, Some(AgentKind::BuildScript), &dependency).would, Verdict::Deny, "{path}");
            }
            // A project's own build, as Python's copies its tree beside it.
            for path in [format!("{app}/app-1.0/AGENTS.md"), format!("{app}/AGENTS.md")] {
                let d = to(&path, Some(AgentKind::BuildScript), &app);
                assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}");
            }
            for path in [format!("{app}/README.md"), format!("{app}/lib/CLAUDE.md.bak"), format!("{home}/.claude/projects/x/y.jsonl"), format!("{app}/.claude/rules")] {
                assert_eq!(planted_on(on, &path), None, "{path}");
            }
        }
    }

    /// The file that names an agent's MCP servers, each a command it starts:
    /// refused to a script; in a project told to an agent, and in a home
    /// refused to all but the agent whose it is.
    #[test]
    fn a_file_that_names_an_agents_mcp_servers_is_a_place() {
        let to = |on, path: &str, kind: Option<AgentKind>| decide_on(on, path, kind.map(tag).as_ref(), &Code::UNKNOWN, Some("/work/app"));
        for (on, home) in [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev")] {
            let desktop = if on == Platform::MacOs { "Library/Application Support/Claude" } else { ".config/Claude" };
            for name in [format!("{desktop}/claude_desktop_config.json"), ".kiro/settings/mcp.json".into(), ".cursor/mcp.json".into(), ".gemini/settings.json".into(), ".codex/config.toml".into(), ".claude.json".into()] {
                let path = format!("{home}/{name}");
                assert_eq!((to(on, &path, Some(AgentKind::OpenCode)).would, to(on, &path, Some(AgentKind::InstallScript)).would, to(on, &path, None).would), (Verdict::Deny, Verdict::Deny, Verdict::Allow), "{path}");
            }
            for name in [".mcp.json", ".cursor/mcp.json", ".gemini/settings.json", ".kiro/settings/mcp.json", ".codex/config.toml", "packages/a/.codex/config.toml"] {
                let path = format!("/work/app/{name}");
                assert_eq!(planted_on(on, &path).map(|p| (p.what, p.project_relative)), Some((SETTINGS, true)), "{path}");
                assert_eq!((to(on, &path, Some(AgentKind::OpenCode)).would, to(on, &path, Some(AgentKind::BuildScript)).would, to(on, &path, None).would), (Verdict::Log, Verdict::Deny, Verdict::Allow), "{path}");
            }
            for folder in [".kiro", ".kiro/settings", ".codex"] {
                assert!(holds_planted_on(on, &format!("/work/app/{folder}")).is_some_and(|p| p.project_relative), "{folder}");
            }
            for name in [".kiro/specs/x/design.md", ".codex/log/x"] {
                assert_eq!(planted_on(on, &format!("/work/app/{name}")), None, "{name}");
            }
        }
    }

    /// A VPN's settings can name a program to run as it connects: refused to
    /// every session, but where Homebrew keeps them told to an agent, whose
    /// `brew install` may write them.
    #[test]
    fn a_vpns_settings_are_a_place() {
        for (on, path) in [
            (Platform::MacOs, "/etc/wireguard/wg0.conf"),
            (Platform::MacOs, "/private/etc/openvpn/client.conf"),
            (Platform::MacOs, "/etc/ppp/ip-up"),
            (Platform::MacOs, "/etc/ppp/ip-down"),
            (Platform::MacOs, "/Users/e2/Library/Application Support/Tunnelblick/Configurations/w.tblk/Contents/Resources/config.ovpn"),
            (Platform::MacOs, "/Library/Application Support/Tunnelblick/Shared/w.tblk/Contents/Resources/config.ovpn"),
            (Platform::MacOs, "/Users/e2/Library/Application Support/Viscosity/OpenVPN/1/config.conf"),
            (Platform::Linux, "/etc/openvpn/client.conf"),
            (Platform::Linux, "/etc/openvpn/client/w.conf"),
            (Platform::Linux, "/etc/ppp/ip-up"),
            (Platform::Linux, "/etc/ppp/ip-down"),
            (Platform::Linux, "/etc/ipsec.conf"),
            (Platform::Linux, "/etc/swanctl/conf.d/w.conf"),
            (Platform::Linux, "/etc/vpnc/default.conf"),
        ] {
            refused_to_every_session(on, path);
            assert!(planted_on(on, path).is_some_and(|p| p.late_session_only), "{path}");
        }
        for path in ["/opt/homebrew/etc/wireguard/wg0.conf", "/usr/local/etc/openvpn/client.conf"] {
            let to = |kind: Option<AgentKind>| decide_on(Platform::MacOs, path, kind.map(tag).as_ref(), &Code::UNKNOWN, None).would;
            assert_eq!((to(Some(AgentKind::Codex)), to(Some(AgentKind::InstallScript)), to(None)), (Verdict::Log, Verdict::Deny, Verdict::Allow), "{path}");
            assert!(holds_planted_on(Platform::MacOs, path.rsplit_once('/').unwrap().0).is_some_and(|p| p.installed), "{path}");
        }
        // Its secrets are R-101's, and a project's own file no place.
        assert_eq!(crate::protected_on(Platform::Linux, "/etc/wireguard/wg0.conf").map(|p| p.rule), Some("R-101"));
        for path in ["/work/app/client.ovpn", "/work/app/wireguard/wg0.conf"] {
            assert_eq!(planted_on(Platform::Linux, path), None, "{path}");
        }
    }

    /// nvm's shell files, which each new shell reads, are no session's to
    /// change; the programs of a Node.js version nvm or fnm keeps are told to
    /// an agent, whose `nvm install` or `npm install -g` puts them there,
    /// and refused to a script.
    #[test]
    fn nvms_shell_files_and_a_node_versions_programs_are_places_on_macos() {
        let mac = Platform::MacOs;
        let to = |path: &str, folder, kind: Option<AgentKind>| decide_put_on(mac, path, folder, kind.map(tag).as_ref(), &Code::UNKNOWN, Some("/Users/e2/work/app")).would;
        for (platform, home) in [(mac, "/Users/e2"), (Platform::Linux, "/home/dev")] {
            for file in ["nvm.sh", "bash_completion", "nvm-exec"] {
                let path = format!("{home}/.nvm/{file}");
                assert_eq!(planted_on(platform, &path).map(|p| p.what), Some(PROFILE), "{path}");
                for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
                    assert_eq!(decide_on(platform, &path, Some(&tag(kind)), &Code::UNKNOWN, None).would, Verdict::Deny, "{path}");
                }
                assert_eq!(decide_on(platform, &path, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{path}: nvm's own update");
            }
        }
        for version in [
            "/Users/e2/.nvm/versions/node/v22.11.0",
            "/Users/e2/.fnm/node-versions/v22.11.0/installation",
            "/Users/e2/.local/share/fnm/node-versions/v22.11.0/installation",
            "/Users/e2/Library/Application Support/fnm/node-versions/v22.11.0/installation",
        ] {
            for program in ["node", "npm", "tsc"] {
                let path = format!("{version}/bin/{program}");
                assert_eq!((to(&path, false, Some(AgentKind::Codex)), to(&path, false, Some(AgentKind::InstallScript)), to(&path, false, None)), (Verdict::Log, Verdict::Deny, Verdict::Allow), "{path}");
            }
            // A version put in place whole, or its programs.
            for folder in [version.to_owned(), format!("{version}/bin"), version.trim_end_matches("/installation").to_owned()] {
                assert_eq!((to(&folder, true, Some(AgentKind::Codex)), to(&folder, true, Some(AgentKind::InstallScript)), to(&folder, true, None)), (Verdict::Log, Verdict::Deny, Verdict::Allow), "{folder}");
            }
            // Told once for the folder, not for each program.
            assert_eq!(program_folder_on(mac, &format!("{version}/bin/npm")), Some(format!("{}/bin", version.to_lowercase())));
        }
        // What npm and nvm write as they work.
        for path in [
            "/Users/e2/.nvm/versions/node/v22.11.0/lib/node_modules/x/index.js",
            "/Users/e2/.nvm/versions/node/v22.11.0/share/man/man1/node.1",
            "/Users/e2/.nvm/.cache/bin/node-v22.11.0-darwin-arm64/files/bin/node",
            "/Users/e2/.nvm/alias/default",
            "/Users/e2/work/app/.nvmrc",
            "/Users/e2/Library/Application Support/fnm/aliases/default",
        ] {
            assert_eq!(planted_on(mac, path), None, "{path}");
        }
        assert_eq!(to("/Users/e2/.nvm", true, Some(AgentKind::Codex)), Verdict::Deny, "it holds the shell files");
    }

    /// What Homebrew's git, ssh, npm and OpenSSL read for every run: told to an
    /// agent, whose `brew install` may write it, refused to a script, and none
    /// on Linux.
    #[test]
    fn homebrews_settings_that_name_a_program_are_told_to_an_agent_and_refused_to_a_script() {
        let tag = |kind| AgentTag { kind, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
        for (path, kind) in [
            ("/opt/homebrew/etc/gitconfig", GIT_CONFIG),
            ("/usr/local/etc/gitconfig", GIT_CONFIG),
            ("/opt/homebrew/etc/npmrc", TOOL),
            ("/opt/homebrew/etc/ssh/ssh_config", SSH_SYSTEM),
            ("/opt/homebrew/etc/openssl@3/openssl.cnf", TOOL),
        ] {
            assert_eq!(planted_on(Platform::MacOs, path).map(|p| (p.what, p.installed)), Some((kind, true)), "{path}");
            let to = |who: Option<&AgentTag>| decide_on(Platform::MacOs, path, who, &Code::UNKNOWN, Some("/work/app")).would;
            assert_eq!((to(Some(&tag(AgentKind::Codex))), to(Some(&tag(AgentKind::InstallScript))), to(None)), (Verdict::Log, Verdict::Deny, Verdict::Allow), "{path}");
            assert_eq!(planted_on(Platform::Linux, path), None, "{path}");
            let folder = path.rsplit_once('/').unwrap().0;
            let put = |who: Option<&AgentTag>| decide_put_on(Platform::MacOs, folder, true, who, &Code::UNKNOWN, Some("/work/app")).would;
            // `/usr/local/etc` holds PAM's settings too.
            let agents = if folder == "/usr/local/etc" { Verdict::Deny } else { Verdict::Log };
            assert_eq!((put(Some(&tag(AgentKind::Codex))), put(Some(&tag(AgentKind::InstallScript))), put(None)), (agents, Verdict::Deny, Verdict::Allow), "{folder}");
        }
        assert_eq!(holds_planted_on(Platform::MacOs, "/opt/homebrew/etc/nginx"), None);
        for path in ["/opt/homebrew/etc/my.cnf", "/opt/homebrew/etc/openssl@3/cert.pem", "/opt/homebrew/etc/gitconfig.default", "/opt/homebrew/etc/ssh/moduli"] {
            assert_eq!(planted_on(Platform::MacOs, path), None, "{path}");
        }
    }

    /// Each is refused to an agent and to a script's session when written,
    /// as every R-013 place is, and the developer, and any process outside
    /// every session, is not refused.
    #[test]
    fn a_session_is_refused_a_write_of_the_administrators_settings_and_the_developer_is_not() {
        let (script, agent) = (tag(AgentKind::InstallScript), tag(AgentKind::ClaudeCode));
        let decide = |path, who: Option<&AgentTag>| decide_on(Platform::Linux, path, who, &Code::UNKNOWN, Some("/home/dev/work/app"));
        for (path, _) in ADMIN_SETTINGS {
            for who in [&script, &agent, &tag(AgentKind::BuildScript), &tag(AgentKind::Codex)] {
                let d = decide(path, Some(who));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path} {:?}", who.kind);
            }
            let d = decide(path, None);
            assert_eq!(d.would, Verdict::Allow, "{path}: the developer");
            assert_eq!(d.rule, None, "{path}: and not recorded");
            // A folder put at a folder, or a link made at the file, is judged as one.
            let put = decide_put_on(Platform::Linux, path, false, Some(&agent), &Code::UNKNOWN, None);
            assert_eq!(put.would, Verdict::Deny, "{path}: a link put there");
            assert_eq!(decide_put_on(Platform::Linux, path, false, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{path}");
        }
    }

    /// A web server's code is told to an agent and refused to a script,
    /// as installed code is, wherever below a webroot it lies; a file that
    /// is not code, a webroot in a project, and a folder beside one are not
    /// judged.
    #[test]
    fn a_web_servers_code_is_told_to_an_agent_and_refused_to_a_script() {
        let linux = Platform::Linux;
        let (script, agent) = (tag(AgentKind::InstallScript), tag(AgentKind::ClaudeCode));
        let decide = |path, who: Option<&AgentTag>| decide_on(linux, path, who, &Code::UNKNOWN, Some("/home/dev/work/app"));
        for path in [
            "/var/www/html/index.php",
            "/var/www/html/wp-content/uploads/2026/12/shell.PHP",
            "/var/www/index.phtml",
            "/var/www/html/x.phar",
            "/var/www/app/WEB-INF/x.jsp",
            "/var/www/html/x.jspx",
            "/var/www/cgi/x.cgi",
            "/var/www/cgi/x.pl",
            "/var/www/html/x.asp",
            "/var/www/html/x.aspx",
            "/srv/www/site/a/b/c/index.php",
            "/srv/http/x.php",
            "/usr/lib/cgi-bin/x.cgi",
            "/usr/lib/cgi-bin/sub/x.pl",
        ] {
            let p = planted_on(linux, path).unwrap_or_else(|| panic!("{path} is code"));
            assert_eq!((p.what, p.installed, p.late_session_only, p.on_path), (WEB_CODE, true, true, false), "{path}");
            let d = decide(path, Some(&agent));
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{path}: told to an agent");
            let d = decide(path, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}: refused to a script");
            assert_eq!(decide(path, None).would, Verdict::Allow, "{path}: the developer");
            assert!(installed_code_on(linux, path), "{path}");
        }
        for path in [
            "/var/www/html/index.html",
            "/var/www/html/style.css",
            "/var/www/html/app.js",
            "/var/www/html/x.php.txt",
            "/var/www/html/phpx",
            "/var/www/html/.htaccess",
            "/var/www",
            "/var/wwwx/x.php",
            "/var/log/www/x.php",
            "/srv/other/x.php",
            "/srv/x.php",
            "/usr/lib/x.php",
            "/usr/lib/cgi-binx/x.cgi",
            "/home/dev/project/www/index.php",
            "/home/dev/work/app/public/index.php",
            "/opt/site/index.php",
        ] {
            assert_eq!(planted_on(linux, path), None, "{path}");
        }
        // A script inside the project it builds in may write installed code
        // there: composer in `/var/www/app` writes `.php` files by design.
        let inside = decide_on(linux, "/var/www/app/vendor/x.php", Some(&script), &Code::UNKNOWN, Some("/var/www/app"));
        assert_eq!(inside.would, Verdict::Allow, "{inside:?}");
    }

    /// The folders of the settings are held, so a folder or link put at one
    /// is judged, and the neighbours that packages own are not.
    #[test]
    fn the_folders_of_the_administrators_settings_are_held_and_their_neighbours_are_not() {
        let linux = Platform::Linux;
        let holds = |p| holds_planted_on(linux, p);
        for folder in [
            "/etc/ssh",
            "/etc/ssh/sshd_config.d",
            "/etc/ssh/ssh_config.d",
            "/usr/local/share",
            "/usr/local/share/ca-certificates",
            "/etc/pki",
            "/etc/pki/ca-trust",
            "/etc/pki/ca-trust/source",
            "/etc/pki/ca-trust/source/anchors",
            "/etc/systemd/logind.conf.d",
            "/etc/systemd/sleep.conf.d",
            "/etc/audit",
            "/etc/audit/rules.d",
            "/etc/selinux",
            "/etc/apparmor.d",
            "/etc/apparmor.d/disable",
            "/etc/apparmor.d/force-complain",
            "/etc/sysctl.d",
            "/etc/rsyslog.d",
            "/etc/fail2ban",
            "/etc/fail2ban/jail.d",
            "/etc/ufw",
            "/etc/iptables",
            "/etc/firewalld",
            "/etc/firewalld/zones",
            "/etc/firewalld/zones/x",
            "/etc/sysconfig",
            "/etc/postfix",
            "/etc/exim4",
            "/etc/exim4/conf.d",
            "/srv",
        ] {
            let p = holds(folder).unwrap_or_else(|| panic!("{folder} is held"));
            assert!(p.late_session_only && !p.installed, "{folder}");
        }
        for folder in ["/var/www", "/srv/www", "/srv/http", "/usr/lib/cgi-bin"] {
            let p = holds(folder).unwrap_or_else(|| panic!("{folder} is held"));
            assert_eq!((p.what, p.installed, p.late_session_only), (WEB_FOLDER, true, true), "{folder}");
        }
        // Pinned beside them: certificates the system's tools write, and the
        // folders below a webroot, whose files are places by their names.
        for folder in [
            "/etc/ssl",
            "/etc/ssl/certs",
            "/usr/share/ca-certificates",
            "/etc/pki/tls",
            "/etc/pki/ca-trust/extracted",
            "/etc/ssh/x",
            "/etc/audit/plugins.d",
            "/etc/ufw/applications.d",
            "/var/www/html",
            "/var/www/html/sub",
            "/srv/other",
            "/usr/lib/cgi-bin/sub",
            "/etc/postfix/dynamicmaps.cf.d",
            "/etc/sysconfig/network-scripts",
        ] {
            assert_eq!(holds(folder), None, "{folder}");
        }
        for folder in ["/etc/audit", "/etc/pki/ca-trust/source/anchors", "/var/www", "/srv"] {
            assert_eq!(holds_planted_on(Platform::MacOs, folder), None, "{folder}");
        }
        // A folder put at one, or in the way of one, by a session.
        let agent = tag(AgentKind::ClaudeCode);
        for folder in ["/etc/ssh/sshd_config.d", "/etc/audit/rules.d", "/etc/sysctl.d", "/etc/pki/ca-trust/source/anchors"] {
            let d = decide_put_on(linux, folder, true, Some(&agent), &Code::UNKNOWN, None);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{folder}");
            assert_eq!(decide_put_on(linux, folder, true, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{folder}: the developer");
        }
        let web = decide_put_on(linux, "/var/www", true, Some(&agent), &Code::UNKNOWN, None);
        assert_eq!((web.would, web.rule), (Verdict::Log, Some(RULE)), "a webroot put by an agent is told");
    }

    /// Package-owned places stay out: the checks above name them. A hostile
    /// path is judged in bounded time.
    #[test]
    fn a_hostile_path_is_judged_against_the_settings_in_bounded_time() {
        let long = format!("/etc/ssh/{}", "a".repeat(1 << 20));
        let deep = format!("/var/www{}/x.php", "/d".repeat(100_000));
        let dots = format!("/etc/ssh{}/sshd_config", "/..".repeat(100_000));
        let started = std::time::Instant::now();
        for path in [&long, &deep, &dots] {
            let _ = planted_on(Platform::Linux, path);
            let _ = holds_planted_on(Platform::Linux, path);
        }
        assert_eq!(planted_on(Platform::Linux, &dots), None);
        assert!(planted_on(Platform::Linux, &deep).is_some_and(|p| p.what == WEB_CODE));
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    }
}
