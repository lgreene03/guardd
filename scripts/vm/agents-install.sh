#!/bin/sh
# Installs the three agent variants in a fresh test VM at pinned versions,
# with no key: Claude Code 2.1.319 by Anthropic's native installer and by
# npm, and Codex CLI 0.167.0 by npm. Writes the same settings as
# agent-setup.sh (auto-update off, key read through apiKeyHelper from a
# file) and the Codex setting that keeps its sign-in in a file. Keys are a
# separate step, taken by a person: agent-setup.sh or key-from-clipboard.sh.
#
# Run from the repository root after ssh-key.sh and guest-bootstrap.sh.
# Usage: scripts/vm/agents-install.sh VM
set -eu

vm="${1:?usage: agents-install.sh VM}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ServerAliveInterval=15 "admin@$ip" "$@"; }

echo "1. Claude Code settings: auto-update off, key read by apiKeyHelper"
g 'mkdir -p ~/.claude; cat > ~/.claude/settings.json' <<'EOF'
{
  "env": { "DISABLE_AUTOUPDATER": "1" },
  "apiKeyHelper": "/bin/cat /Users/admin/.config/guard/agent-key"
}
EOF

echo "2. Claude Code 2.1.319, native installer"
g 'test -x ~/.local/bin/claude || curl -fsSL https://claude.ai/install.sh | bash -s 2.1.319'
g '~/.local/bin/claude --version'

echo "3. Claude Code 2.1.319 and Codex CLI 0.167.0 by npm"
g 'PATH=/opt/homebrew/bin:$PATH; node --version; npm --version; npm install -g @anthropic-ai/claude-code@2.1.319 @openai/codex@0.167.0 2>&1 | tail -3'
g '/opt/homebrew/bin/claude --version; PATH=/opt/homebrew/bin:$PATH codex --version'

echo "4. Codex keeps its sign-in in ~/.codex/auth.json"
g 'mkdir -p ~/.codex; test -f ~/.codex/config.toml || printf "%s\n" "# Keep Codex credentials in ~/.codex/auth.json, where they can be checked." "cli_auth_credentials_store = \"file\"" > ~/.codex/config.toml; cat ~/.codex/config.toml'

echo "5. Signatures"
g 'for f in ~/.local/bin/claude /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex; do echo "$f"; codesign -dv "$f" 2>&1 | grep -E "^(Identifier|TeamIdentifier)"; done'
