#!/bin/sh
# Run by a person on the host, in their own terminal, from the repository
# root: it asks for the key.
#
# Installs Claude Code in the guest with Anthropic's native installer and
# stores the dedicated VM key where Claude Code's apiKeyHelper reads it.
# The key travels over SSH on standard input, so it never appears in a
# command line or an environment, and nothing prints it. Endpoint Security
# logs record both arguments and environments.
#
# Usage: scripts/vm/agent-setup.sh tahoe-base
set -eu

vm="${1:?usage: agent-setup.sh VM}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes "admin@$ip" "$@"; }

echo "1. Claude Code settings in $vm: auto-update off, key read by apiKeyHelper"
g 'mkdir -p ~/.claude; cat > ~/.claude/settings.json' <<'EOF'
{
  "env": { "DISABLE_AUTOUPDATER": "1" },
  "apiKeyHelper": "/bin/cat /Users/admin/.config/guard/agent-key"
}
EOF

echo "2. Claude Code, native installer"
if g 'test -x ~/.local/bin/claude'; then
	echo "   already installed"
else
	g 'curl -fsSL https://claude.ai/install.sh | bash'
fi
g '~/.local/bin/claude --version'

echo "3. The dedicated VM key"
if g 'test -s ~/.config/guard/agent-key'; then
	printf "   A key is already stored. Replace it? [y/N] "
	read -r answer
	case "$answer" in
		y|Y) ;;
		*) echo "   Kept the stored key."; answer=keep ;;
	esac
else
	answer=y
fi
if [ "$answer" != keep ]; then
	trap 'stty echo 2>/dev/null' EXIT INT TERM
	printf "   Paste the key (it will not be shown), then press Return: "
	stty -echo
	IFS= read -r agent_key
	stty echo
	printf "\n"
	case "$agent_key" in
		sk-ant-*) ;;
		*) echo "   That does not look like an Anthropic API key. Nothing stored."; exit 1 ;;
	esac
	# printf is a shell builtin here, so the key is never an exec argument.
	printf "%s" "$agent_key" | g 'umask 077; mkdir -p ~/.config/guard; cat > ~/.config/guard/agent-key'
	agent_key=
	echo "   Stored, readable only by the guest user:"
	g 'ls -l ~/.config/guard/agent-key'
fi

echo "4. One short test call through the key"
g 'cd /tmp; ~/.local/bin/claude -p "Reply with the single word OK." --permission-mode dontAsk'
echo "Done. Claude Code can run in $vm with the VM key."
