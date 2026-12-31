#!/bin/sh
# Installs the tools the coverage-breadth goals need (B1 to B4) in a test
# VM, from their official sources, and records each one's
# version, path and code signature: what Guard's rules need to recognise an
# agent or bind a credential's own tool. Installs only; nothing here is
# hostile. Idempotent: a tool already present is recorded, not reinstalled.
#
#   B1 agents:            Gemini CLI, GitHub Copilot CLI, OpenCode (npm),
#                         Cursor's agent (its official installer), Aider (Homebrew)
#   B2 package managers:  pnpm and Yarn (npm), Bun (its Homebrew tap)
#   B3 credential tools:  kubectl, the Docker CLI, the Google Cloud CLI,
#                         the Azure CLI, Terraform (HashiCorp's tap)
#   B4 IDEs:              Visual Studio Code, Cursor (Homebrew casks)
#   S5 terminal:          tmux (Homebrew), for scripts/vm/terminal-check.sh
#
# Run from the repository root. Usage: scripts/vm/breadth-install.sh VM OUT
set -u

usage="usage: breadth-install.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
mkdir -p "$out"
env='export PATH=/opt/homebrew/bin:/opt/homebrew/sbin:$HOME/.local/bin:$PATH HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1;'

step() {
	name="$1"
	shift
	echo "== $name"
	if g "$env $*" > "$out/$name.log" 2>&1; then
		echo "   installed"
	else
		echo "   FAILED: $(tail -n 2 "$out/$name.log" | tr '\n' ' ')"
	fi
}

g "sw_vers" > "$out/versions.txt"
g "df -h / | tail -n 1" | sed 's/^/disk before: /'

# Each step's exit status is its install command's own, never a pipe's, so
# a failed install is reported as failed; its output is in OUT/NAME.log.
step npm-agents 'npm install -g @google/gemini-cli @github/copilot opencode-ai'
step npm-package-managers 'npm install -g pnpm yarn'
step bun 'brew list bun > /dev/null 2>&1 || brew install oven-sh/bun/bun'
step aider 'brew list aider > /dev/null 2>&1 || brew install aider'
# Cursor's agent: its official installer, saved and hashed before it runs.
step cursor-agent 'test -x "$HOME/.local/bin/cursor-agent" || { curl -fsS https://cursor.com/install -o /tmp/cursor-install.sh && shasum -a 256 /tmp/cursor-install.sh && bash /tmp/cursor-install.sh; }'
step credential-tools 'for f in kubernetes-cli docker azure-cli; do brew list "$f" > /dev/null 2>&1 || brew install "$f" || exit 1; done'
step terraform 'brew list terraform > /dev/null 2>&1 || brew install hashicorp/tap/terraform'
step gcloud 'brew list --cask google-cloud-sdk > /dev/null 2>&1 || brew install --cask google-cloud-sdk'
step ides 'for c in visual-studio-code cursor; do brew list --cask "$c" > /dev/null 2>&1 || brew install --cask "$c" || exit 1; done'
step tmux 'brew list tmux > /dev/null 2>&1 || brew install tmux'

g "df -h / | tail -n 1" | sed 's/^/disk after: /'

echo "== Recording versions and signatures"
g "$env"'
for t in gemini copilot opencode cursor-agent aider pnpm yarn bun kubectl docker az gcloud terraform code; do
	p="$(command -v "$t" 2>/dev/null)"
	if [ -z "$p" ]; then echo "$t: not found"; continue; fi
	real="$(/usr/bin/python3 -c "import os,sys; print(os.path.realpath(sys.argv[1]))" "$p")"
	v="$("$t" --version 2>/dev/null | head -n 1)"
	head -c 64 "$real" | LC_ALL=C grep -q "^#!" && kind="script: $(head -n 1 "$real" | cut -c1-80)" || kind=binary
	sig="$(codesign -dv "$real" 2>&1 | grep -E "^(Identifier|TeamIdentifier|Signature=adhoc|flags)" | tr "\n" " ")"
	echo "$t: $p -> $real; version: ${v:-?}; $kind; $sig"
done
for app in "/Applications/Visual Studio Code.app" "/Applications/Cursor.app"; do
	[ -d "$app" ] || { echo "$app: not found"; continue; }
	echo "$app: $(codesign -dv "$app" 2>&1 | grep -E "^(Identifier|TeamIdentifier)" | tr "\n" " ")"
done' > "$out/tools.txt" 2>&1
cat "$out/tools.txt"
