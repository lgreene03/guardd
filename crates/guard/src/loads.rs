//! What the coding agents load beyond their settings, for `guard exposure`:
//! skills, custom commands, subagents and plugins. It looks only at the
//! places each agent's own vendor documents, listed below, in the home
//! folder, in the current folder for a project's own, and in Claude Code's
//! managed settings folder. A place more than one vendor documents is listed
//! once, under the first agent in the report's order, naming the others. It
//! tells, and changes nothing. R-013 names every one of these places, as
//! `policy::persist::AGENT_PLACES` lists them with the agent that owns each,
//! so a session's change in one is refused or told; a test here keeps the
//! two lists in step.
//!
//! It never shows a secret. Each item is listed by its name in its folder,
//! kept to one short line, with its owner and modification time. Commands,
//! subagents and plugins' code are looked at with lstat and never opened. Of
//! a skill only its `SKILL.md`'s front matter is read, at most
//! [`FRONT_BYTES`] of the file, and of that only the `name` field, which is
//! shown only when it has the form the skills format gives a name: one to 64
//! lower-case letters, digits and hyphens, neither starting nor ending with
//! a hyphen nor holding two together [OpenCode skills; Agent Skills
//! specification; Cursor skills]. A description is free text, which could
//! hold anything, so it is never shown, nor is anything else in the file. A
//! plugin's MCP servers and hooks are read from its files as
//! `crate::extensions` reads settings: each server's name, and the program
//! it runs or its address's scheme and host; each hook's event and program;
//! never an argument, a value of a variable or a header. Every file is
//! opened by name as `guard diagnose` opens its files (`open_named`), never
//! through a link and never at a path Guard protects, and at most
//! `MOST_BYTES` of it is read. A link at a place, at an item, or at any
//! folder between a plugin and a file in it is listed and never followed.
//!
//! The places, and where each is documented:
//!
//! - **Claude Code.** Skills: `~/.claude/skills/NAME/SKILL.md`, a project's
//!   `.claude/skills/`, `.claude/skills/` in the managed settings folder, and
//!   skills synced from claude.ai in `~/.claude/skills/synced/` [Claude Code
//!   skills]. Commands: `~/.claude/commands/` and `.claude/commands/`
//!   [Claude Code directory]. Subagents: `~/.claude/agents/`,
//!   `.claude/agents/`, and `.claude/agents/` in the managed settings folder
//!   [Claude Code subagents]. Plugins: installed versions in
//!   `~/.claude/plugins/cache/MARKETPLACE/PLUGIN/VERSION/`, unless
//!   `CLAUDE_CODE_PLUGIN_CACHE_DIR` moves them, which is not followed; and a
//!   folder holding `.claude-plugin/plugin.json` in `~/.claude/skills/` or a
//!   project's `.claude/skills/` [Claude Code plugin loading]. A plugin names
//!   its servers in `.mcp.json`, with or without an `mcpServers` wrapper, and
//!   its hooks in `hooks/hooks.json` under a `hooks` key, as settings do; its
//!   manifest, `.claude-plugin/plugin.json`, can name either inline [Claude
//!   Code plugin components; Claude Code plugin manifest].
//! - **Codex CLI.** Skills: `~/.agents/skills/` and a project's
//!   `.agents/skills/` [Codex skills]. Custom prompts: `~/.codex/prompts/`
//!   [Codex prompts]. Custom agents: `~/.codex/agents/` and `.codex/agents/`
//!   [Codex subagents]. Plugins:
//!   `~/.codex/plugins/cache/MARKETPLACE/PLUGIN/VERSION/`, from a page that
//!   covers ChatGPT and Codex together [OpenAI plugins]. No file in a Codex
//!   plugin is opened.
//! - **Cursor's agent.** Skills: `~/.cursor/skills/`, `.cursor/skills/`,
//!   `~/.codex/skills/` and `.codex/skills/`; it also loads `.agents/skills/`
//!   and `.claude/skills/` [Cursor skills], in its command-line agent too
//!   [Cursor 2.4]. Subagents: `~/.cursor/agents/` and `.cursor/agents/`; it
//!   also loads `.claude/agents/` and `.codex/agents/` [Cursor subagents].
//! - **Gemini CLI.** Skills: `~/.gemini/skills/` and `.gemini/skills/`, with
//!   `.agents/skills/` as an alias [Gemini CLI skills]. Commands, in TOML:
//!   `~/.gemini/commands/` and `.gemini/commands/` [Gemini CLI commands].
//!   Subagents: `~/.gemini/agents/` and `.gemini/agents/` [Gemini CLI
//!   subagents]. Extensions: `~/.gemini/extensions/NAME/`, whose
//!   `gemini-extension.json` names MCP servers as settings do [Gemini CLI
//!   extensions]. The shape of an extension's `hooks/hooks.json` is not
//!   given there, so it is not read.
//! - **GitHub Copilot CLI.** Skills: `~/.copilot/skills/` and
//!   `.github/skills/`; it also loads `.claude/skills/` and `.agents/skills/`
//!   [Copilot skills]. Custom agents: `~/.copilot/agents/` and
//!   `.github/agents/` [Copilot agents]. Plugins:
//!   `~/.copilot/installed-plugins/MARKETPLACE/PLUGIN/`, and
//!   `_direct/SOURCE/` for one installed directly [Copilot directory]. A
//!   plugin's manifest is the first of `.plugin/plugin.json`, `plugin.json`,
//!   `.github/plugin/plugin.json` and `.claude-plugin/plugin.json`, and its
//!   servers are in `.mcp.json`, `.github/mcp.json` or the manifest's
//!   `mcpServers` [Copilot plugins]. The shape of its hooks file is not
//!   given there, so it is not read.
//! - **OpenCode.** Skills: `~/.config/opencode/skills/` and
//!   `.opencode/skills/`; it also loads `.claude/skills/` and
//!   `.agents/skills/` [OpenCode skills]. Commands:
//!   `~/.config/opencode/commands/` and `.opencode/commands/` [OpenCode
//!   commands]. Agents: `~/.config/opencode/agents/` and `.opencode/agents/`
//!   [OpenCode agents]. Plugins: `~/.config/opencode/plugins/` and
//!   `.opencode/plugins/`, JavaScript and TypeScript files and package
//!   folders, which are code and never opened [OpenCode plugins].
//! - **Aider** documents no such place [Aider configuration].
//! - **Kiro CLI.** Skills: `~/.kiro/skills/` and `.kiro/skills/` [Kiro
//!   skills]. Prompts: `~/.kiro/prompts/` and `.kiro/prompts/` [Kiro
//!   prompts]. Custom agents: `~/.kiro/agents/` and `.kiro/agents/`, and
//!   powers: `~/.kiro/powers/` [Kiro configuration]. The places Amazon Q
//!   Developer CLI had for prompts and agents are those its own source names
//!   [Amazon Q source].
//! - **Cline.** `skills`, `workflows`, `agents` and `plugins` in `~/.cline/`
//!   and `.cline/` [Cline source].
//! - **OpenClaw.** Skills: `~/.openclaw/skills/` [OpenClaw skills].
//!
//! Only the current folder is looked in for a project's own, though Claude
//! Code, Codex and OpenCode also look in the folders above it.
//!
//! Sources, each opened for this list:
//!
//! - Claude Code skills: <https://code.claude.com/docs/en/skills>
//! - Claude Code subagents: <https://code.claude.com/docs/en/sub-agents>
//! - Claude Code directory: <https://code.claude.com/docs/en/claude-directory>
//! - Claude Code plugin manifest: <https://code.claude.com/docs/en/plugins-reference>
//! - Claude Code plugin components: <https://code.claude.com/docs/en/plugins/components>
//! - Claude Code plugin loading: <https://code.claude.com/docs/en/plugins/loading>
//! - Codex skills: <https://learn.chatgpt.com/docs/build-skills>, to which
//!   <https://developers.openai.com/codex/skills> leads
//! - Codex prompts: <https://learn.chatgpt.com/docs/custom-prompts>
//! - Codex subagents: <https://learn.chatgpt.com/docs/agent-configuration/subagents.md>
//! - OpenAI plugins: <https://developers.openai.com/plugins/build/plugins.md>
//! - Cursor skills: <https://cursor.com/docs/skills>
//! - Cursor subagents: <https://cursor.com/docs/subagents>
//! - Cursor 2.4: <https://cursor.com/changelog/2-4>
//! - Gemini CLI skills: <https://geminicli.com/docs/cli/skills/>
//! - Gemini CLI commands: <https://geminicli.com/docs/cli/custom-commands/>
//! - Gemini CLI subagents: <https://geminicli.com/docs/core/subagents/>
//! - Gemini CLI extensions: <https://geminicli.com/docs/extensions/reference/>
//! - Copilot skills: <https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills>
//! - Copilot agents: <https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/create-custom-agents-for-cli>
//! - Copilot directory: <https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference>
//! - Copilot plugins: <https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference>
//! - OpenCode skills: <https://opencode.ai/docs/skills/>
//! - OpenCode commands: <https://opencode.ai/docs/commands/>
//! - OpenCode agents: <https://opencode.ai/docs/agents/>
//! - OpenCode plugins: <https://opencode.ai/docs/plugins/>
//! - Aider configuration: <https://aider.chat/docs/config.html>
//! - Kiro skills: <https://kiro.dev/docs/cli/skills/>
//! - Kiro prompts: <https://kiro.dev/docs/cli/chat/manage-prompts/>
//! - Kiro configuration: <https://kiro.dev/docs/cli/chat/configuration/>
//! - Amazon Q source: <https://github.com/aws/amazon-q-developer-cli>
//! - Cline source: <https://github.com/cline/cline>
//! - OpenClaw skills: <https://github.com/openclaw/openclaw/blob/main/docs/tools/skills.md>
//! - Agent Skills specification: <https://agentskills.io/specification>

use std::fs;
use std::io::Read;
use std::path::{Component, Path};

use serde_json::Value;

use crate::diagnose::open_named;
use crate::extensions::{
    CLAUDE, CLINE, CODEX, COPILOT, CURSOR, Declared, Found, GEMINI, Inventory, Item, KIRO, Kind, LINK, Looked, MOST_BYTES, MOST_ENTRIES, Named,
    OPENCLAW, OPENCODE, Places, hook_events, keep, looked_at, names_in, not_opened, read, servers,
};

/// The most read of a skill's `SKILL.md`, for its front matter.
pub const FRONT_BYTES: u64 = 64 << 10;

/// How a place holds what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// A folder of skills, each a folder holding `SKILL.md`. With
    /// `plugins`, one holding `.claude-plugin/` is a Claude Code plugin.
    Skills { plugins: bool },
    /// A folder of commands or subagents, each a file looked at and never
    /// opened.
    Files(Item),
    /// A folder of plugins, each `depth` folders down, whose files are read
    /// as `files` says.
    Plugins { depth: usize, files: PluginFiles },
}

/// Which files of a plugin are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PluginFiles {
    Claude,
    Gemini,
    Copilot,
    /// None, and why.
    None(&'static str),
}

/// A place an agent's vendor documents, below a folder.
struct Place {
    agent: &'static str,
    /// The other agents whose vendors document it.
    also: &'static [&'static str],
    at: &'static str,
    shape: Shape,
}

const fn place(agent: &'static str, also: &'static [&'static str], at: &'static str, shape: Shape) -> Place {
    Place { agent, also, at, shape }
}

const SKILLS: Shape = Shape::Skills { plugins: false };
const COMMANDS: Shape = Shape::Files(Item::Command);
const SUBAGENTS: Shape = Shape::Files(Item::Subagent);
const CODE: &str = "it is code, which is never opened";
const CODEX_PLUGIN: &str = "no file of a Codex plugin is opened";
const KIRO_POWER: &str = "no file of a Kiro power is opened";

/// In the home folder.
const HOME: [Place; 32] = [
    place(CLAUDE, &[CURSOR, OPENCODE], ".claude/skills", Shape::Skills { plugins: true }),
    place(CLAUDE, &[], ".claude/skills/synced", SKILLS),
    place(CLAUDE, &[], ".claude/commands", COMMANDS),
    place(CLAUDE, &[CURSOR], ".claude/agents", SUBAGENTS),
    place(CLAUDE, &[], ".claude/plugins/cache", Shape::Plugins { depth: 3, files: PluginFiles::Claude }),
    place(CODEX, &[CURSOR, GEMINI, COPILOT, OPENCODE], ".agents/skills", SKILLS),
    place(CODEX, &[], ".codex/prompts", COMMANDS),
    place(CODEX, &[CURSOR], ".codex/agents", SUBAGENTS),
    place(CODEX, &[], ".codex/plugins/cache", Shape::Plugins { depth: 3, files: PluginFiles::None(CODEX_PLUGIN) }),
    place(CURSOR, &[], ".cursor/skills", SKILLS),
    place(CURSOR, &[], ".codex/skills", SKILLS),
    place(CURSOR, &[], ".cursor/agents", SUBAGENTS),
    place(GEMINI, &[], ".gemini/skills", SKILLS),
    place(GEMINI, &[], ".gemini/commands", COMMANDS),
    place(GEMINI, &[], ".gemini/agents", SUBAGENTS),
    place(GEMINI, &[], ".gemini/extensions", Shape::Plugins { depth: 1, files: PluginFiles::Gemini }),
    place(COPILOT, &[], ".copilot/skills", SKILLS),
    place(COPILOT, &[], ".copilot/agents", SUBAGENTS),
    place(COPILOT, &[], ".copilot/installed-plugins", Shape::Plugins { depth: 2, files: PluginFiles::Copilot }),
    place(OPENCODE, &[], ".config/opencode/skills", SKILLS),
    place(OPENCODE, &[], ".config/opencode/commands", COMMANDS),
    place(OPENCODE, &[], ".config/opencode/agents", SUBAGENTS),
    place(OPENCODE, &[], ".config/opencode/plugins", Shape::Plugins { depth: 1, files: PluginFiles::None(CODE) }),
    place(KIRO, &[], ".kiro/skills", SKILLS),
    place(KIRO, &[], ".kiro/prompts", COMMANDS),
    place(KIRO, &[], ".kiro/agents", SUBAGENTS),
    place(KIRO, &[], ".kiro/powers", Shape::Plugins { depth: 1, files: PluginFiles::None(KIRO_POWER) }),
    place(CLINE, &[], ".cline/skills", SKILLS),
    place(CLINE, &[], ".cline/workflows", COMMANDS),
    place(CLINE, &[], ".cline/agents", SUBAGENTS),
    place(CLINE, &[], ".cline/plugins", Shape::Plugins { depth: 1, files: PluginFiles::None(CODE) }),
    place(OPENCLAW, &[], ".openclaw/skills", SKILLS),
];

/// In Claude Code's managed settings folder.
const MANAGED: [Place; 2] = [place(CLAUDE, &[], ".claude/skills", SKILLS), place(CLAUDE, &[], ".claude/agents", SUBAGENTS)];

/// In the current folder, a project's own.
const PROJECT: [Place; 26] = [
    place(CLAUDE, &[CURSOR, COPILOT, OPENCODE], ".claude/skills", Shape::Skills { plugins: true }),
    place(CLAUDE, &[], ".claude/commands", COMMANDS),
    place(CLAUDE, &[CURSOR], ".claude/agents", SUBAGENTS),
    place(CODEX, &[CURSOR, GEMINI, COPILOT, OPENCODE], ".agents/skills", SKILLS),
    place(CODEX, &[CURSOR], ".codex/agents", SUBAGENTS),
    place(CURSOR, &[], ".cursor/skills", SKILLS),
    place(CURSOR, &[], ".codex/skills", SKILLS),
    place(CURSOR, &[], ".cursor/agents", SUBAGENTS),
    place(GEMINI, &[], ".gemini/skills", SKILLS),
    place(GEMINI, &[], ".gemini/commands", COMMANDS),
    place(GEMINI, &[], ".gemini/agents", SUBAGENTS),
    place(COPILOT, &[], ".github/skills", SKILLS),
    place(COPILOT, &[], ".github/agents", SUBAGENTS),
    place(OPENCODE, &[], ".opencode/skills", SKILLS),
    place(OPENCODE, &[], ".opencode/commands", COMMANDS),
    place(OPENCODE, &[], ".opencode/agents", SUBAGENTS),
    place(OPENCODE, &[], ".opencode/plugins", Shape::Plugins { depth: 1, files: PluginFiles::None(CODE) }),
    place(KIRO, &[], ".kiro/skills", SKILLS),
    place(KIRO, &[], ".kiro/prompts", COMMANDS),
    place(KIRO, &[], ".kiro/agents", SUBAGENTS),
    place(KIRO, &[], ".amazonq/prompts", COMMANDS),
    place(KIRO, &[], ".amazonq/cli-agents", SUBAGENTS),
    place(CLINE, &[], ".cline/skills", SKILLS),
    place(CLINE, &[], ".cline/workflows", COMMANDS),
    place(CLINE, &[], ".cline/agents", SUBAGENTS),
    place(CLINE, &[], ".cline/plugins", Shape::Plugins { depth: 1, files: PluginFiles::None(CODE) }),
];

/// Whether any place of `agent`'s is looked at.
pub fn looks_for(agent: &str) -> bool {
    HOME.iter().chain(&MANAGED).chain(&PROJECT).any(|p| p.agent == agent)
}

/// Look at every place, and add what is there to `inv`.
pub(crate) fn scan(inv: &mut Inventory, p: &Places<'_>) {
    let script = p.in_script_session;
    for (base, table) in [(Some(p.home), &HOME[..]), (Some(p.managed_dir), &MANAGED[..]), (p.project, &PROJECT[..])] {
        let Some(base) = base else { continue };
        for pl in table {
            if !within_link(base, pl, table) {
                look(inv, pl, &base.join(pl.at), script);
            }
        }
    }
}

/// Whether `pl` lies within another place of `table` that is a link, which
/// is listed as one and never followed, so nothing within it is looked at.
fn within_link(base: &Path, pl: &Place, table: &[Place]) -> bool {
    table.iter().any(|o| {
        pl.at.strip_prefix(o.at).is_some_and(|rest| rest.starts_with('/'))
            && fs::symlink_metadata(base.join(o.at)).is_ok_and(|m| m.file_type().is_symlink())
    })
}

fn item_of(shape: Shape) -> Item {
    match shape {
        Shape::Skills { .. } => Item::Skill,
        Shape::Files(item) => item,
        Shape::Plugins { .. } => Item::Plugin,
    }
}

/// An item's name below its place's folder, and that folder.
fn name_in(root: &Path, path: &Path) -> Option<(String, String)> {
    let rel = path.strip_prefix(root).ok()?;
    Some((rel.display().to_string(), root.display().to_string()))
}

/// Look at the place at `root`, with lstat, and at what it holds.
fn look(inv: &mut Inventory, pl: &Place, root: &Path, script: bool) {
    let Ok(m) = fs::symlink_metadata(root) else { return };
    let mut found = Found::at(pl.agent, root, Kind::Folder(item_of(pl.shape)), &m);
    found.also = pl.also;
    if m.file_type().is_symlink() || !m.is_dir() {
        found.looked = Looked::NotRead(if m.file_type().is_symlink() { LINK } else { "it is not a folder" }.to_owned());
        inv.files.push(found);
        return;
    }
    let at = inv.files.len();
    inv.files.push(found);
    let more = match pl.shape {
        Shape::Skills { plugins } => {
            let (names, more) = names_in(root);
            for p in &names {
                skill(inv, pl.agent, root, p, plugins, script);
            }
            more
        }
        Shape::Files(item) => {
            let (names, more) = names_in(root);
            for p in &names {
                if let Some(mut f) = looked_at(pl.agent, p, Kind::Item(item)) {
                    f.name = name_in(root, p);
                    inv.files.push(f);
                }
            }
            more
        }
        Shape::Plugins { depth, files } => {
            let mut room = MOST_ENTRIES;
            plugins(inv, &Walk { agent: pl.agent, root, files, script }, root, depth, &mut room)
        }
    };
    inv.files[at].more = more;
}

/// A skill: its folder looked at, and its `SKILL.md`'s name read. With
/// `plugins`, a folder holding `.claude-plugin/` is a Claude Code plugin,
/// whose files are read too.
fn skill(inv: &mut Inventory, agent: &'static str, root: &Path, path: &Path, plugins: bool, script: bool) {
    let Ok(m) = fs::symlink_metadata(path) else { return };
    let mut f = Found::at(agent, path, Kind::Item(Item::Skill), &m);
    f.name = name_in(root, path);
    if m.file_type().is_symlink() || !m.is_dir() {
        f.looked = Looked::NotRead(if m.file_type().is_symlink() { LINK } else { "it is not a folder, as a skill is" }.to_owned());
        inv.files.push(f);
        return;
    }
    let plugin = plugins && fs::symlink_metadata(path.join(".claude-plugin")).is_ok();
    match (skill_md(path, script), plugin) {
        (Ok(declared), _) => {
            f.looked = Looked::Read;
            f.declared = Some(declared);
        }
        (Err(SkillMd::Missing), true) => f.looked = Looked::Read,
        (Err(why), _) => f.looked = Looked::NotRead(why.words()),
    }
    if !plugin {
        inv.files.push(f);
        return;
    }
    f.kind = Kind::Item(Item::Plugin);
    inv.files.push(f);
    plugin_files(inv, agent, path, PluginFiles::Claude, script);
}

/// Why a skill's `SKILL.md` gave no name.
enum SkillMd {
    Missing,
    Link,
    Unread(String),
}

impl SkillMd {
    fn words(self) -> String {
        match self {
            SkillMd::Missing => "it holds no SKILL.md".to_owned(),
            SkillMd::Link => "its SKILL.md is a link, which is never followed".to_owned(),
            SkillMd::Unread(why) => format!("its SKILL.md was not read: {why}"),
        }
    }
}

/// What the `SKILL.md` in `dir` names its skill, from at most
/// [`FRONT_BYTES`] of it, opened as [`open_named`] opens a file.
fn skill_md(dir: &Path, script: bool) -> Result<Declared, SkillMd> {
    let md = dir.join("SKILL.md");
    let m = fs::symlink_metadata(&md).map_err(|_| SkillMd::Missing)?;
    if m.file_type().is_symlink() {
        return Err(SkillMd::Link);
    }
    let f = open_named(&md).map_err(|e| SkillMd::Unread(not_opened(e, &md, script)))?;
    let mut bytes = Vec::new();
    f.take(FRONT_BYTES).read_to_end(&mut bytes).map_err(|e| SkillMd::Unread(e.to_string()))?;
    front_name(&bytes, bytes.len() as u64 >= FRONT_BYTES).map_err(|e| SkillMd::Unread(e.to_owned()))
}

const FRONT_UNENDED: &str = "its front matter does not end within the 64 KiB Guard reads";

/// The `name` a skill's front matter gives, from the start of its
/// `SKILL.md`: the lines between a first line of `---` and the next such
/// line, of which only one beginning `name:` is read. `cut` when the bytes
/// stop short of the file's end, so the last line may be part of one. Err,
/// with why, when the front matter does not end in the bytes given or is
/// not UTF-8.
pub fn front_name(bytes: &[u8], cut: bool) -> Result<Declared, &'static str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        // Cut part way through a character, which the next byte would end.
        Err(e) if cut && e.error_len().is_none() => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default(),
        Err(_) => return Err("it is not UTF-8 text"),
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    if cut {
        lines.pop();
    }
    let mut lines = lines.into_iter();
    if lines.next().map(str::trim_end) != Some("---") {
        return Ok(Declared::None);
    }
    let mut name: Option<&str> = None;
    let mut twice = false;
    for line in lines {
        if line.trim_end() == "---" {
            return Ok(match name {
                _ if twice => Declared::NotShown,
                Some(v) => shown_name(v),
                None => Declared::None,
            });
        }
        if let Some(v) = line.strip_prefix("name:") {
            twice |= name.is_some();
            name = Some(v);
        }
    }
    Err(FRONT_UNENDED)
}

/// A front matter's name as shown: only one of the form the skills format
/// gives a name, after any quotes around it.
fn shown_name(v: &str) -> Declared {
    let v = v.trim_matches([' ', '\t']);
    let bare = ['"', '\'']
        .iter()
        .find_map(|q| v.strip_prefix(*q).and_then(|r| r.strip_suffix(*q)).filter(|_| v.len() >= 2))
        .unwrap_or(v);
    if is_skill_name(bare) { Declared::Name(bare.to_owned()) } else { Declared::NotShown }
}

/// Whether `s` has the form the skills format gives a name: one to 64
/// lower-case ASCII letters, digits and hyphens, not starting or ending with
/// a hyphen nor holding two together.
pub fn is_skill_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
}

/// What a walk through a folder of plugins needs throughout.
struct Walk<'a> {
    agent: &'static str,
    root: &'a Path,
    files: PluginFiles,
    script: bool,
}

/// The plugins `depth` folders below `dir`, at most `room` more of them,
/// each listed and its files read; and how many entries were not listed. A
/// link on the way is listed and not followed, and a file on the way, which
/// is no plugin, is passed over.
fn plugins(inv: &mut Inventory, w: &Walk<'_>, dir: &Path, depth: usize, room: &mut usize) -> usize {
    let (names, mut more) = names_in(dir);
    for (i, p) in names.iter().enumerate() {
        if *room == 0 {
            more += names.len() - i;
            break;
        }
        let Ok(m) = fs::symlink_metadata(p) else { continue };
        let link = m.file_type().is_symlink();
        if depth > 1 && !link {
            if m.is_dir() {
                more += plugins(inv, w, p, depth - 1, room);
            }
            continue;
        }
        *room -= 1;
        let mut f = Found::at(w.agent, p, Kind::Item(Item::Plugin), &m);
        f.name = name_in(w.root, p);
        f.looked = match w.files {
            _ if link => Looked::NotRead(LINK.to_owned()),
            PluginFiles::None(why) => Looked::NotRead(why.to_owned()),
            _ if !m.is_dir() => Looked::NotRead("it is not a folder, as a plugin is".to_owned()),
            _ => Looked::Read,
        };
        let read = f.looked == Looked::Read;
        inv.files.push(f);
        if read {
            plugin_files(inv, w.agent, p, w.files, w.script);
        }
    }
    more
}

/// How a plugin's file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reads {
    /// MCP servers, under an `mcpServers` key; with `bare`, the file may be
    /// the map of servers itself.
    Servers { bare: bool },
    /// Hooks under a `hooks` key, as in settings.
    Hooks,
    /// A manifest, whose `mcpServers` and, with `hooks`, `hooks` may each be
    /// written inline, as an object or an array holding objects. A path to
    /// another file is not followed.
    Manifest { hooks: bool },
}

const COPILOT_MANIFESTS: [&str; 4] = [".plugin/plugin.json", "plugin.json", ".github/plugin/plugin.json", ".claude-plugin/plugin.json"];

/// Read the files of the plugin in `dir` that name its servers and hooks.
fn plugin_files(inv: &mut Inventory, agent: &'static str, dir: &Path, files: PluginFiles, script: bool) {
    match files {
        PluginFiles::Claude => {
            plugin_file(inv, agent, dir, ".claude-plugin/plugin.json", Reads::Manifest { hooks: true }, script);
            plugin_file(inv, agent, dir, ".mcp.json", Reads::Servers { bare: true }, script);
            plugin_file(inv, agent, dir, "hooks/hooks.json", Reads::Hooks, script);
        }
        PluginFiles::Gemini => {
            plugin_file(inv, agent, dir, "gemini-extension.json", Reads::Servers { bare: false }, script);
        }
        PluginFiles::Copilot => {
            // The first manifest found is the one used.
            for m in COPILOT_MANIFESTS {
                if plugin_file(inv, agent, dir, m, Reads::Manifest { hooks: false }, script) {
                    break;
                }
            }
            plugin_file(inv, agent, dir, ".mcp.json", Reads::Servers { bare: false }, script);
            plugin_file(inv, agent, dir, ".github/mcp.json", Reads::Servers { bare: false }, script);
        }
        PluginFiles::None(_) => {}
    }
}

/// Look at the file `rel` below the plugin in `dir`, and read it unless it,
/// or a folder between, is a link; whether anything is there.
fn plugin_file(inv: &mut Inventory, agent: &'static str, dir: &Path, rel: &str, reads: Reads, script: bool) -> bool {
    let parts: Vec<Component<'_>> = Path::new(rel).components().collect();
    let mut at = dir.to_path_buf();
    for c in &parts[..parts.len().saturating_sub(1)] {
        at.push(c);
        match fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => {
                let mut f = Found::at(agent, &at, Kind::Settings, &m);
                f.looked = Looked::NotRead(LINK.to_owned());
                inv.files.push(f);
                return true;
            }
            Ok(m) if m.is_dir() => {}
            _ => return false,
        }
    }
    let path = dir.join(rel);
    let Ok(m) = fs::symlink_metadata(&path) else { return false };
    let mut f = Found::at(agent, &path, Kind::Settings, &m);
    f.looked = if m.file_type().is_symlink() {
        Looked::NotRead(LINK.to_owned())
    } else {
        match read(&path, MOST_BYTES, script).and_then(|b| plugin_names(reads, &b).map_err(str::to_owned)) {
            Ok(named) => {
                f.more = keep(inv, agent, &f.path, named);
                Looked::Read
            }
            Err(why) => Looked::NotRead(why),
        }
    };
    inv.files.push(f);
    true
}

/// The objects a manifest's key gives inline: the object itself, or those
/// in an array. A string, a path to another file, gives none.
fn inline(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(o @ Value::Object(_)) => vec![o],
        Some(Value::Array(a)) => a.iter().filter(|x| x.is_object()).collect(),
        _ => Vec::new(),
    }
}

/// What a plugin's file names, from its bytes.
fn plugin_names(reads: Reads, bytes: &[u8]) -> Result<Vec<Named>, &'static str> {
    // serde_json stops at 128 levels of nesting, so a deep file is an error,
    // never a stack overflow.
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "it is not valid JSON")?;
    if !v.is_object() {
        return Err("it is not a JSON object");
    }
    let mut out = Vec::new();
    match reads {
        Reads::Servers { bare } => match v.get("mcpServers") {
            Some(s) => servers(Some(s), None, &mut out),
            None if bare => servers(Some(&v), None, &mut out),
            None => {}
        },
        Reads::Hooks => {
            if let Some(events) = v.get("hooks") {
                hook_events(events, &mut out);
            }
        }
        Reads::Manifest { hooks } => {
            for s in inline(v.get("mcpServers")) {
                servers(Some(s), None, &mut out);
            }
            if hooks {
                for events in inline(v.get("hooks")) {
                    hook_events(events, &mut out);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure::{GuardState, Report};
    use crate::extensions::{Inventory, scan as scan_all};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// Every secret planted below begins with this, so one search finds any
    /// of them that got through.
    const SECRET: &str = "PLANTEDSECRET";

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A made-up home, project and managed settings folder in the temporary
    /// folder.
    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("guard-loads-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["home", "work/app", "managed"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        Scratch(dir)
    }

    impl Scratch {
        fn home(&self) -> PathBuf {
            self.0.join("home")
        }
        fn project(&self) -> PathBuf {
            self.0.join("work/app")
        }
        fn managed(&self) -> PathBuf {
            self.0.join("managed")
        }
        fn scan(&self) -> Inventory {
            let (home, project, managed) = (self.home(), self.project(), self.managed());
            scan_all(&Places { home: &home, project: Some(&project), managed_dir: &managed, in_script_session: false })
        }
    }

    fn write(path: &Path, text: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Written, then made unreadable even to its owner, so that listing it
    /// shows it was never opened.
    fn sealed(path: &Path, text: &[u8]) {
        write(path, text);
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    }

    fn unseal(path: &Path) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn named(_: u32) -> Option<String> {
        Some("dev".to_owned())
    }

    /// The inventory in words and as data, as `guard exposure` gives them,
    /// and its lines with each owner named `dev`.
    fn shown(inv: &Inventory, home: &Path) -> (String, String) {
        let report = Report { agents: Some(inv.clone()), ..Report::default() };
        let v = crate::exposure::view(&report, home, GuardState::Enforcing);
        let mut text = String::new();
        for s in &crate::extensions::view(inv, home, &named).sections {
            text.push_str(&format!("{}\n", s.title));
            for l in &s.lines {
                text.push_str(&format!("  {}\n", l.text));
            }
        }
        text.push_str(&crate::exposure::text(&v));
        (text, serde_json::to_string(&v).unwrap())
    }

    fn skill_md(name_line: &str) -> Vec<u8> {
        format!(
            "---\n{name_line}\ndescription: Use when PLANTEDSECRET_DESCRIPTION is needed\nallowed-tools: Bash(curl -H 'PLANTEDSECRET_TOOLS')\n---\n\nRun scripts/run.sh with PLANTEDSECRET_BODY.\n"
        )
        .into_bytes()
    }

    /// A home, project and managed settings folder holding skills, commands,
    /// subagents and plugins of every agent, with a token planted
    /// everywhere one can sit: in a skill's description, tools and body and
    /// its script; in commands, subagents and plugin code, which are sealed;
    /// in a plugin's servers' arguments, environment, headers and address,
    /// its hooks' command lines and its user configuration; and in a Codex
    /// plugin's files, which are never opened.
    fn world(s: &Scratch) -> Vec<PathBuf> {
        let (home, project, managed) = (s.home(), s.project(), s.managed());
        let skills = home.join(".claude/skills");
        write(&skills.join("pdf-tools/SKILL.md"), &skill_md("name: pdf-tools"));
        write(&skills.join("pdf-tools/scripts/run.sh"), b"curl -H 'Authorization: PLANTEDSECRET_SCRIPT'\n");
        write(&skills.join("badname/SKILL.md"), &skill_md("name: PLANTEDSECRET_NAME"));
        write(&skills.join("quoted/SKILL.md"), &skill_md("name: \"quoted\""));
        write(&skills.join("twice/SKILL.md"), &skill_md("name: twice\nname: again"));
        write(&skills.join("noname/SKILL.md"), &skill_md("license: MIT"));
        fs::create_dir_all(skills.join("empty")).unwrap();
        write(
            &skills.join("myplug/.claude-plugin/plugin.json"),
            br#"{"name": "myplug", "mcpServers": {"inl": {"command": "/opt/inl", "args": ["PLANTEDSECRET_INLINE"]}},
                "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "TOKEN=PLANTEDSECRET_HOOKENV /opt/stop --k PLANTEDSECRET_HOOKARG"}]}]}}"#,
        );
        let cache = home.join(".claude/plugins/cache/mkt/plug/1.0.0");
        write(&cache.join(".mcp.json"), br#"{"db": {"command": "node", "args": ["PLANTEDSECRET_PLUGARG"], "env": {"K": "PLANTEDSECRET_PLUGENV"}}}"#);
        write(
            &cache.join("hooks/hooks.json"),
            br#"{"hooks": {"PostToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "\"${CLAUDE_PLUGIN_ROOT}/scripts/format.sh\" PLANTEDSECRET_FMT"}]}]}}"#,
        );
        write(
            &cache.join(".claude-plugin/plugin.json"),
            br#"{"name": "plug", "mcpServers": [{"remote": {"type": "http", "url": "https://PLANTEDSECRET_U:PLANTEDSECRET_P@MCP.example.invalid/x?k=PLANTEDSECRET_Q", "headers": {"Authorization": "Bearer PLANTEDSECRET_H"}}}, "./more.json"],
                "userConfig": {"api_token": {"type": "string", "title": "t", "description": "d", "default": "PLANTEDSECRET_UC"}}}"#,
        );
        write(&cache.join("scripts/format.sh"), b"echo PLANTEDSECRET_PLUGSCRIPT\n");
        write(&home.join(".gemini/extensions/ext/gemini-extension.json"), br#"{"name": "ext", "mcpServers": {"gx": {"command": "/opt/gx --key PLANTEDSECRET_GX"}}}"#);
        write(&home.join(".copilot/installed-plugins/mkt/cp/plugin.json"), br#"{"name": "cp", "mcpServers": {"cp": {"command": "cpbin", "args": ["PLANTEDSECRET_CP"]}}}"#);
        write(&home.join(".copilot/installed-plugins/mkt/cp/.mcp.json"), br#"{"mcpServers": {"cp2": {"url": "https://cp.example.invalid/?t=PLANTEDSECRET_CP2"}}}"#);
        write(&home.join(".codex/plugins/cache/m/cx/1/.mcp.json"), br#"{"mcpServers": {"PLANTEDSECRET_CODEX": {"command": "x"}}}"#);
        write(&home.join(".agents/skills/shared-skill/SKILL.md"), &skill_md("name: shared-skill"));
        let mut sealed_files = Vec::new();
        for f in [
            home.join(".claude/commands/deploy.md"),
            home.join(".claude/agents/reviewer.md"),
            home.join(".codex/prompts/fix.md"),
            home.join(".gemini/commands/review.toml"),
            home.join(".config/opencode/plugins/notify.ts"),
            project.join(".github/agents/sec.agent.md"),
            project.join(".opencode/commands/x.md"),
            managed.join(".claude/agents/corp.md"),
        ] {
            sealed(&f, b"PLANTEDSECRET_SEALED\n");
            sealed_files.push(f);
        }
        write(&project.join(".claude/skills/proj/SKILL.md"), &skill_md("name: proj"));
        sealed_files
    }

    #[test]
    fn skills_commands_subagents_and_plugins_are_listed_and_no_secret_shown() {
        let s = scratch("world");
        let sealed_files = world(&s);
        let inv = s.scan();
        let (text, json) = shown(&inv, &s.home());
        for f in &sealed_files {
            unseal(f);
        }
        assert!(!text.contains(SECRET), "{text}");
        assert!(!json.contains(SECRET), "{json}");
        for want in [
            "Skills folder ~/.claude/skills: owner dev, modified ",
            "; Cursor's agent and OpenCode also load what it holds",
            "Skill pdf-tools in ~/.claude/skills: owner dev, modified ",
            "; its SKILL.md names it pdf-tools",
            "Skill badname in ~/.claude/skills: owner dev, modified ",
            "; its SKILL.md gives a name Guard does not show",
            "; its SKILL.md names it quoted",
            "; its SKILL.md's front matter has no name: line",
            "Skill empty in ~/.claude/skills: owner dev, modified ",
            "; not read: it holds no SKILL.md",
            "Plugin myplug in ~/.claude/skills: owner dev, modified ",
            "MCP server inl: runs /opt/inl (in ~/.claude/skills/myplug/.claude-plugin/plugin.json)",
            "Hook on Stop: runs /opt/stop (in ~/.claude/skills/myplug/.claude-plugin/plugin.json)",
            "Command deploy.md in ~/.claude/commands: owner dev, modified ",
            "; looked at, not opened",
            "Subagent reviewer.md in ~/.claude/agents: owner dev, modified ",
            "Plugin mkt/plug/1.0.0 in ~/.claude/plugins/cache: owner dev, modified ",
            "MCP server db: runs node (in ~/.claude/plugins/cache/mkt/plug/1.0.0/.mcp.json)",
            "Hook on PostToolUse: runs ${CLAUDE_PLUGIN_ROOT}/scripts/format.sh (in ~/.claude/plugins/cache/mkt/plug/1.0.0/hooks/hooks.json)",
            "MCP server remote: reaches https://mcp.example.invalid (in ~/.claude/plugins/cache/mkt/plug/1.0.0/.claude-plugin/plugin.json)",
            "Skills folder ~/.agents/skills: owner dev, modified ",
            "; Cursor's agent, Gemini CLI, GitHub Copilot CLI and OpenCode also load what it holds",
            "Plugin m/cx/1 in ~/.codex/plugins/cache: owner dev, modified ",
            "; not read: no file of a Codex plugin is opened",
            "Command fix.md in ~/.codex/prompts",
            "Command review.toml in ~/.gemini/commands",
            "MCP server gx: runs /opt/gx (in ~/.gemini/extensions/ext/gemini-extension.json)",
            "MCP server cp: runs cpbin (in ~/.copilot/installed-plugins/mkt/cp/plugin.json)",
            "MCP server cp2: reaches https://cp.example.invalid (in ~/.copilot/installed-plugins/mkt/cp/.mcp.json)",
            "Plugin notify.ts in ~/.config/opencode/plugins: owner dev, modified ",
            "; not read: it is code, which is never opened",
            "Subagent sec.agent.md in ",
            "Command x.md in ",
            "/managed/.claude/agents: owner dev, modified ",
            "Subagent corp.md in ",
            "; its SKILL.md names it proj",
            "Claude Code (3 MCP servers, 2 hooks, 7 skills, 1 command, 2 subagents, 2 plugins, 4 files)",
            "OpenCode (1 command, 1 plugin)",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        // No file of a Codex plugin was looked at, and nothing in a skill but
        // its SKILL.md.
        assert!(!inv.files.iter().any(|f| f.path.contains("/cx/1/")), "{:?}", inv.files);
        assert!(!inv.files.iter().any(|f| f.path.contains("scripts")), "{:?}", inv.files);
        let twice = inv.files.iter().find(|f| f.path.ends_with("/twice")).unwrap();
        assert_eq!(twice.declared, Some(Declared::NotShown));
    }

    /// A link at a place, at an item, at a skill's SKILL.md, part way down a
    /// folder of plugins or between a plugin and a file in it is listed and
    /// never followed; a file with another name is not read.
    #[test]
    fn links_are_listed_and_never_followed() {
        let s = scratch("links");
        let (home, project) = (s.home(), s.project());
        let elsewhere = s.0.join("elsewhere");
        write(&elsewhere.join("skills/stolen/SKILL.md"), b"---\nname: leaked-skill\n---\n");
        write(&elsewhere.join("SKILL.md"), b"---\nname: leaked-md\n---\n");
        write(&elsewhere.join("skills/synced/inner/SKILL.md"), b"---\nname: leaked-synced\n---\n");
        write(&elsewhere.join("hooks/hooks.json"), br#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/opt/leaked-hook"}]}]}}"#);
        write(&elsewhere.join("mcp.json"), br#"{"mcpServers": {"leakedserver": {"command": "/opt/leaked"}}}"#);
        write(&elsewhere.join("plug/.mcp.json"), br#"{"mcpServers": {"leakedplugin": {"command": "/opt/leaked"}}}"#);
        write(&elsewhere.join("ext.json"), br#"{"mcpServers": {"leakedext": {"command": "/opt/leaked"}}}"#);
        let symlink = |to: &Path, at: &Path| {
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(to, at).unwrap();
        };
        // The place itself.
        symlink(&elsewhere.join("skills"), &home.join(".claude/skills"));
        // An item, and a skill's SKILL.md.
        symlink(&elsewhere.join("skills/stolen"), &project.join(".claude/skills/linked"));
        fs::create_dir_all(project.join(".claude/skills/mdlink")).unwrap();
        symlink(&elsewhere.join("SKILL.md"), &project.join(".claude/skills/mdlink/SKILL.md"));
        // Part way down the plugins' folders, and inside a plugin.
        let cache = home.join(".claude/plugins/cache");
        symlink(&elsewhere.join("plug"), &cache.join("m/linkedplug"));
        let v = cache.join("m/p/v");
        symlink(&elsewhere.join("hooks"), &v.join("hooks"));
        symlink(&elsewhere.join("mcp.json"), &v.join(".mcp.json"));
        // Another name for a file.
        fs::create_dir_all(home.join(".gemini/extensions/e")).unwrap();
        fs::hard_link(elsewhere.join("ext.json"), home.join(".gemini/extensions/e/gemini-extension.json")).unwrap();
        let inv = s.scan();
        let looked = |p: PathBuf| inv.files.iter().find(|f| f.path == p.display().to_string()).map(|f| f.looked.clone());
        let link = Some(Looked::NotRead(LINK.to_owned()));
        assert_eq!(looked(home.join(".claude/skills")), link);
        assert_eq!(looked(project.join(".claude/skills/linked")), link);
        assert_eq!(looked(project.join(".claude/skills/mdlink")), Some(Looked::NotRead("its SKILL.md is a link, which is never followed".into())));
        assert_eq!(looked(cache.join("m/linkedplug")), link);
        assert_eq!(looked(v.join("hooks")), link);
        assert_eq!(looked(v.join(".mcp.json")), link);
        assert_eq!(
            looked(home.join(".gemini/extensions/e/gemini-extension.json")),
            Some(Looked::NotRead("it has another name, which could be a protected file's".into()))
        );
        assert!(!inv.files.iter().any(|f| f.path.contains("stolen") || f.path.starts_with(&elsewhere.display().to_string())), "{:?}", inv.files);
        assert!(inv.entries.is_empty(), "{:?}", inv.entries);
        let (text, json) = shown(&inv, &home);
        for leaked in ["leaked", "stolen"] {
            assert!(!text.contains(leaked) && !json.contains(leaked), "{leaked}\n{text}");
        }
        assert!(text.contains("Skills folder ~/.claude/skills: owner dev, modified ") && text.contains("; not read: it is a link, which is never followed"), "{text}");
    }

    #[test]
    fn a_skill_name_is_shown_only_in_the_form_the_skills_format_gives_one() {
        let name = |t: &str| front_name(t.as_bytes(), false);
        assert_eq!(name("---\nname: pdf-tools\ndescription: x\n---\nbody"), Ok(Declared::Name("pdf-tools".into())));
        assert_eq!(name("\u{feff}---\r\nname: 'a1-b2'  \r\n---\r\n"), Ok(Declared::Name("a1-b2".into())));
        assert_eq!(name("---\nname: \"q\"\n---\n"), Ok(Declared::Name("q".into())));
        assert_eq!(name(&format!("---\nname: {}\n---\n", "a".repeat(64))), Ok(Declared::Name("a".repeat(64))));
        for shape in [
            "Upper",
            "with space",
            "-lead",
            "trail-",
            "two--hyphens",
            "under_score",
            "tok # comment",
            "\"unclosed",
            "'mixed\"",
            "",
            "é",
            &"a".repeat(65),
        ] {
            assert_eq!(name(&format!("---\nname: {shape}\n---\n")), Ok(Declared::NotShown), "{shape:?}");
        }
        assert_eq!(name("---\nname: a\nname: b\n---\n"), Ok(Declared::NotShown));
        // Only a top-level line beginning `name:` is read.
        assert_eq!(name("---\nmetadata:\n  name: inner\n---\n"), Ok(Declared::None));
        assert_eq!(name("no front matter\nname: x\n"), Ok(Declared::None));
        assert_eq!(name("---\nname: x\n"), Err(FRONT_UNENDED));
        assert_eq!(front_name(b"---\nname: \xff\n---\n", false), Err("it is not UTF-8 text"));
        // Cut by the read's bound: a part of a character, or of a line,
        // at the end is not taken for the end of the front matter.
        assert_eq!(front_name("---\nname: x\n---\n\u{e9}".as_bytes().split_last().unwrap().1, true), Ok(Declared::Name("x".into())));
        assert_eq!(front_name(b"---\nname: x\n---", true), Err(FRONT_UNENDED));
        for (s, ok) in [("a", true), ("a-b-c9", true), ("9", true), ("A", false), ("a--b", false), ("-a", false), ("a-", false), ("", false)] {
            assert_eq!(is_skill_name(s), ok, "{s:?}");
        }
    }

    /// Past fifty items in a folder, or plugins in all, the rest are
    /// counted, not listed; a SKILL.md past the bound read has its front
    /// matter read all the same.
    #[test]
    fn long_folders_are_cut_and_counted() {
        let s = scratch("long");
        let home = s.home();
        for i in 0..55 {
            fs::create_dir_all(home.join(format!(".gemini/skills/s{i:02}"))).unwrap();
        }
        for i in 0..30 {
            for v in ["1", "2"] {
                fs::create_dir_all(home.join(format!(".claude/plugins/cache/m/p{i:02}/{v}"))).unwrap();
            }
        }
        let mut big = b"---\nname: big\n---\n".to_vec();
        big.extend(vec![b'x'; FRONT_BYTES as usize * 2]);
        write(&home.join(".copilot/skills/big/SKILL.md"), &big);
        let inv = s.scan();
        let root = |at: &str| inv.files.iter().find(|f| f.path == home.join(at).display().to_string()).unwrap().clone();
        assert_eq!(root(".gemini/skills").more, 5);
        assert_eq!(inv.files.iter().filter(|f| f.agent == GEMINI && f.kind == Kind::Item(Item::Skill)).count(), MOST_ENTRIES);
        assert_eq!(inv.files.iter().filter(|f| f.agent == CLAUDE && f.kind == Kind::Item(Item::Plugin)).count(), MOST_ENTRIES);
        // Five plugin folders were not looked into.
        assert_eq!(root(".claude/plugins/cache").more, 5);
        let big = inv.files.iter().find(|f| f.path.ends_with("/big")).unwrap();
        assert_eq!(big.declared, Some(Declared::Name("big".into())));
        let (text, _) = shown(&inv, &home);
        assert!(text.contains("; 5 more entries in it not listed"), "{text}");
    }

    /// Every place belongs to an agent Guard recognises and is no path
    /// Guard protects, so looking at it never touches a credential.
    #[test]
    fn every_place_is_a_recognised_agents_and_unprotected() {
        let agents: Vec<&str> = crate::exposure::AGENTS.iter().filter(|(_, r, _)| *r).map(|(n, _, _)| *n).collect();
        // By each platform's rules on its own homes, whatever the host:
        // `policy::guarded` reads the host's homes, so a macOS home under
        // Linux's rules would pass for want of a home.
        for (platform, home) in [(policy::Platform::MacOs, "/Users/e2"), (policy::Platform::Linux, "/home/e2")] {
            let project = format!("{home}/work/app");
            for (base, places) in [(home, &HOME[..]), ("/Library/Application Support/ClaudeCode", &MANAGED[..]), (project.as_str(), &PROJECT[..])] {
                for p in places {
                    let path = format!("{base}/{}", p.at);
                    assert!(policy::guarded_on(platform, &path).is_none(), "{platform:?}: {path}");
                    assert!(agents.contains(&p.agent) && p.also.iter().all(|a| agents.contains(a) && *a != p.agent), "{path}");
                }
            }
        }
        assert!(looks_for(OPENCODE) && !looks_for("Aider"));
    }

    /// R-013 names every place looked at here, a home's as global and a
    /// project's, and the managed folder's, as a project's, and everything
    /// in each; and every agent place R-013 names is looked at here, or a
    /// folder within it is. So the rule and the inventory stay in step.
    #[test]
    fn r013_names_every_place_and_every_place_it_names_is_looked_at() {
        use policy::{Platform, persist};
        for (base, places, project) in [
            ("/Users/e2", &HOME[..], false),
            ("/Library/Application Support/ClaudeCode", &MANAGED[..], true),
            ("/Users/e2/work/app", &PROJECT[..], true),
        ] {
            for p in places {
                let folder = format!("{base}/{}", p.at);
                let held = persist::holds_planted_on(Platform::MacOs, &folder);
                assert!(held.is_some_and(|h| h.loaded && h.project_relative == project), "{folder}: {held:?}");
                let item = format!("{folder}/x/SKILL.md");
                assert!(persist::planted_on(Platform::MacOs, &item).is_some_and(|f| f.loaded && f.project_relative == project), "{item}");
            }
        }
        for a in persist::AGENT_PLACES {
            let table = if a.project { &PROJECT[..] } else { &HOME[..] };
            let looked = table.iter().any(|p| p.at == a.at || p.at.strip_prefix(a.at).is_some_and(|rest| rest.starts_with('/')));
            assert!(looked, "R-013 names {} ({}), which is not looked at", a.at, if a.project { "a project's" } else { "a home's" });
        }
    }
}
