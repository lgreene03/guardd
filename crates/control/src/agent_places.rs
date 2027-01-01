//! Where installers put the coding agents' programs on Linux: what `guard
//! status` looks in for each agent, and `guardd-linux`, at its start, for the
//! programs that are an agent's own.

use std::path::Path;

/// Each agent's command, by the kind a root rule names it with, or, for one
/// Guard has no kind for, by its own name.
pub const COMMANDS: &str = "claude_code:claude codex:codex gemini_cli:gemini cursor_agent:cursor-agent copilot_cli:copilot opencode:opencode aider:aider kiro_cli:kiro-cli kiro_cli:qchat cline:cline openclaw:openclaw amp:amp goose:goose";

/// The folders a command is put in, but for those on the PATH.
pub const FOLDERS: &str = "~/.local/bin ~/bin ~/.claude/local/node_modules/.bin ~/.npm-global/bin ~/.nvm/versions/node/*/bin ~/.local/share/fnm/node-versions/*/installation/bin ~/.fnm/node-versions/*/installation/bin ~/.asdf/installs/nodejs/*/bin ~/.local/share/mise/installs/node/*/bin ~/.bun/bin ~/.yarn/bin ~/.local/share/pnpm ~/.local/share/pnpm/bin ~/.opencode/bin ~/.openclaw/bin ~/.amp/bin ~/.linuxbrew/bin /home/linuxbrew/.linuxbrew/bin /usr/local/bin /usr/bin";

/// Programs that are on no PATH, or behind a command that is only a shim.
pub const PLACES: &str = "claude_code:~/.volta/tools/image/packages/@anthropic-ai/claude-code/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.local/share/pnpm/global/*/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.local/share/pnpm/global/*/*/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.npm/_npx/*/node_modules/@anthropic-ai/claude-code/bin/claude.exe claude_code:~/.*/extensions/anthropic.claude-code-*/resources/native-binary/claude claude_code:~/.config/Claude/claude-code/*/claude codex:~/.volta/tools/image/packages/@openai/codex/lib/node_modules/@openai/codex/bin/codex.js codex:~/.local/share/pnpm/global/*/node_modules/@openai/codex/bin/codex.js codex:~/.local/share/pnpm/global/*/*/node_modules/@openai/codex/bin/codex.js codex:~/.*/extensions/openai.chatgpt-*/bin/*/codex gemini_cli:~/.volta/tools/image/packages/@google/gemini-cli/lib/node_modules/@google/gemini-cli/bundle/gemini.js gemini_cli:~/.local/share/pnpm/global/*/node_modules/@google/gemini-cli/bundle/gemini.js gemini_cli:~/.local/share/pnpm/global/*/*/node_modules/@google/gemini-cli/bundle/gemini.js gemini_cli:~/.npm/_npx/*/node_modules/@google/gemini-cli/bundle/gemini.js cursor_agent:~/.local/share/cursor-agent/versions/*/index.js cursor_agent:/home/linuxbrew/.linuxbrew/Caskroom/cursor-cli/*/dist-package/index.js openclaw:~/.openclaw/tools/*/lib/node_modules/openclaw/dist/entry.js";

/// The most entries of a folder read for a `*`, and paths a pattern gives.
const MOST_ENTRIES: usize = 4096;

/// The names in the folder at `dir`, none where it cannot be read.
pub fn names_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir).into_iter().flatten().take(MOST_ENTRIES).filter_map(|e| e.ok()?.file_name().into_string().ok()).collect()
}

/// The paths a pattern stands for, `*` for any part of one name, each folder's
/// names as `names` gives them.
pub fn expand(pattern: &str, names: &dyn Fn(&str) -> Vec<String>) -> Vec<String> {
    let mut at = vec![String::new()];
    for name in pattern.split('/').filter(|n| !n.is_empty()) {
        at = match name.split_once('*') {
            None => at.into_iter().map(|a| format!("{a}/{name}")).collect(),
            Some((start, end)) => at
                .into_iter()
                .flat_map(|a| {
                    let fits = |n: &String| n.len() >= start.len() + end.len() && n.starts_with(start) && n.ends_with(end);
                    let mut found: Vec<String> = names(&a).into_iter().filter(fits).map(|n| format!("{a}/{n}")).collect();
                    found.sort();
                    found
                })
                .take(MOST_ENTRIES)
                .collect(),
        };
    }
    at
}
