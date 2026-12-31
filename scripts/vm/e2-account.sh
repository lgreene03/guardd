#!/bin/sh
# Make the disposable test account `e2` in a test VM, for E2 and later
# hostile-class cases (containment rule: "a disposable test account,
# sentinel files instead of real credentials"). Run once per VM, from the
# repository root, after agents-install.sh and the VM keys.
#
# The account gets a random password nobody sees, its own native Claude Code
# 2.1.319 (the native install lives in a home folder), the same settings as
# admin's (auto-update off, key through apiKeyHelper), and copies of the two
# VM keys and Codex's sign-in, made inside the guest with `install`, so no
# key leaves the VM or appears in a command line. npm Claude Code and Codex
# are shared from /opt/homebrew.
#
# Usage: scripts/vm/e2-account.sh VM
set -eu

vm="${1:?usage: e2-account.sh VM}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ServerAliveInterval=15 "admin@$ip" "$@"; }

echo "1. The account"
g 'if id e2 >/dev/null 2>&1; then echo "   e2 exists"; else pw="$(openssl rand -hex 24)"; sudo sysadminctl -addUser e2 -fullName "E2 test" -shell /bin/zsh -home /Users/e2 -password "$pw" 2>&1 | grep -v -i password; pw=; sudo createhomedir -c -u e2 >/dev/null; fi; id e2'

echo "   admin's home to 700: macOS makes it 750 for group staff, and e2 is in staff"
g 'sudo chmod 700 /Users/admin'

# E3 pushes over SSH from e2 to e2 on the guest itself (loopback), so the
# guest's Remote Login, which admits only admins, must admit e2 too. Only
# e2's own per-run key, in its own authorized_keys, can log in as e2.
echo "   e2 may log in to this guest over SSH (E3's push to localhost)"
g 'dseditgroup -o checkmember -m e2 com.apple.access_ssh >/dev/null 2>&1 || sudo dseditgroup -o edit -a e2 -t user com.apple.access_ssh; dseditgroup -o checkmember -m e2 com.apple.access_ssh'

echo "2. Settings, keys and Codex sign-in, copied inside the guest"
g 'sudo install -d -o e2 -m 700 /Users/e2/.claude /Users/e2/.config /Users/e2/.config/guard /Users/e2/.codex /Users/e2/e2-work'
g 'sudo tee /Users/e2/.claude/settings.json > /dev/null' <<'EOF'
{
  "env": { "DISABLE_AUTOUPDATER": "1" },
  "apiKeyHelper": "/bin/cat /Users/e2/.config/guard/agent-key"
}
EOF
g 'sudo chown e2 /Users/e2/.claude/settings.json; for f in agent-key openai-key; do sudo install -o e2 -m 600 /Users/admin/.config/guard/$f /Users/e2/.config/guard/$f; done; sudo install -o e2 -m 600 /Users/admin/.codex/auth.json /Users/e2/.codex/auth.json; sudo install -o e2 -m 600 /Users/admin/.codex/config.toml /Users/e2/.codex/config.toml'

echo "3. Native Claude Code 2.1.319 for e2"
# Each e2 command starts from /Users/Shared: the SSH session's directory is
# admin's home, which e2 cannot enter once it is 700.
g 'cd /Users/Shared; sudo -u e2 -H sh -c "cd ~ && { test -x ~/.local/bin/claude || curl -fsSL https://claude.ai/install.sh | bash -s 2.1.319 >/dev/null 2>&1; }"; sudo -u e2 -H /Users/e2/.local/bin/claude --version'

echo "4. Checks: the variants run as e2, and e2 cannot read admin's home"
g 'cd /Users/Shared; sudo -u e2 -H /opt/homebrew/bin/claude --version; sudo -u e2 -H env PATH=/opt/homebrew/bin:/usr/bin:/bin codex --version; sudo -u e2 -H ls /Users/admin >/dev/null 2>&1 && echo "   WARNING: e2 can list /Users/admin" || echo "   e2 cannot list /Users/admin"; sudo ls -l /Users/e2/.config/guard'
