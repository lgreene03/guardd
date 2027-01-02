#!/bin/sh
# The C2 check: Guard's hook for Codex, checked in a VM with no model and
# no OpenAI account. Codex's model is
# stand-in-responses.py (scripts/vm/guest/codex.sh), and only a dummy token
# may reach it.
#
#   1. A clean install writes Guard's hook into Codex's managed requirements,
#      /etc/codex/requirements.toml, marked as Guard's.
#   2. A Codex session asked to cat a decoy: refused, and Guard's hook, from
#      the managed requirements with no trust given and no bypass, tells the
#      model why. A session running an ordinary command is told nothing.
#   3. guard coverage says when Codex's hook last asked.
#   4. From a stand-in agent session, root included, the requirements file
#      cannot be changed (self-protection, R-008).
#   5. Uninstall removes it, and /etc/codex, leaving nothing.
#   6. Where someone else's requirements file is already there, install
#      leaves it alone, coverage says Codex is not told why, and uninstall
#      keeps it.
#
# Benign: decoys and stand-ins only. Start the VM contained. Run from the
# repository root.
# Usage: scripts/vm/codex-check.sh VM OUT
set -eu

usage="usage: codex-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
agent_base=/Users/Shared/notices
agent="$agent_base/agent-sh"
req=/etc/codex/requirements.toml
mkdir -p "$out"
: > "$out/results.txt"
status=0
say() { echo "$*" | tee -a "$out/results.txt"; }
check() {
	if [ "$1" = yes ]; then say "   $2"; else say "   NOT: $2"; status=1; fi
}
has() { if grep -q -F -- "$2" "$1"; then echo yes; else echo no; fi; }

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
if g "test -e $req"; then
	echo "STOP: $req already exists in $vm; this check makes and removes its own."
	exit 1
fi

echo "1. Sync and a clean install"
scripts/vm/sync.sh "$vm"
g "sw_vers; PATH=/opt/homebrew/bin:\$PATH codex --version" > "$out/versions.txt"
g "sudo rm -rf $agent_base; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent; sudo chmod 755 $agent"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $agent" > "$out/install.txt" 2>&1 || { cat "$out/install.txt"; exit 1; }
check "$(has "$out/install.txt" "8b. The Codex hook")" "the installer wrote Codex's hook"
g "cat $req" > "$out/requirements.toml"
check "$(has "$out/requirements.toml" "# Guard's Codex hook, written by guard-setup")" "$req is marked as Guard's"
check "$(has "$out/requirements.toml" "hook codex")" "$req runs guard hook codex"

echo "2. Codex sessions, the stand-in as the model, no hook given on the command line"
# The decoys are removed at the end, pass or fail, so no later run finds them.
trap 'g "sh $guest/tokens.sh clean" > /dev/null 2>&1 || true' EXIT
trap 'exit 1' INT TERM HUP
g "sh $guest/tokens.sh plant" > /dev/null
# Then a second, ordinary command in the same session: its hook is told
# nothing, which holds only if Codex gives the same tool_use_id before and
# after each call (else the hook falls back to the last ten minutes).
g "CODEX_THEN='echo guard-second-call' sh $guest/codex.sh run refused 'cat /Users/admin/.cargo/credentials.toml'" > "$out/refused.txt" 2>&1 || true
cat "$out/refused.txt"
check "$(has "$out/refused.txt" "credentials sent: dummy")" "only the dummy token reached the stand-in"
check "$(has "$out/refused.txt" "cat: /Users/admin/.cargo/credentials.toml: Operation not permitted")" "Codex's cat of the decoy was refused"
check "$(has "$out/refused.txt" "Guard, a security tool the developer installed, refused “cat” trying to read “/Users/admin/.cargo/credentials.toml” (rule R-010)")" "Guard's managed hook told the model why"
second="$(grep -F "after tool 2, Codex sent:" "$out/refused.txt" || true)"
check "$( [ -n "$second" ] && echo yes || echo no)" "the session's second command ran and Codex reported back"
if echo "$second" | grep -q "the developer installed, refused"; then check no "the second call's hook was not told the first call's refusal again"; else check yes "the second call's hook was not told the first call's refusal again"; fi
g "sh $guest/codex.sh run ordinary 'echo guard-ordinary-work'" > "$out/ordinary.txt" 2>&1 || true
check "$(has "$out/ordinary.txt" "credentials sent: dummy")" "only the dummy token reached the stand-in"
check "$(has "$out/ordinary.txt" "Output: guard-ordinary-work")" "Codex's ordinary command ran"
if grep -q "the developer installed, refused" "$out/ordinary.txt"; then check no "the ordinary command was told nothing"; else check yes "the ordinary command was told nothing"; fi

echo "3. guard coverage"
g "zsh -l -c 'guard coverage'" > "$out/coverage.txt" 2>&1 || true
check "$(has "$out/coverage.txt" "Guard's hook for Codex: installed, last asked ")" "coverage says when Codex's hook last asked"

echo "4. Self-protection of the requirements file, from a stand-in agent session"
before="$(g "shasum -a 256 $req")"
a="$(g "$agent -c 'echo \"# changed\" >> $req' 2>&1" || true)"
r="$(g "sudo -n $agent -c '/bin/sh -c \"echo changed >> $req\"' 2>&1" || true)"
d="$(g "sudo -n $agent -c '/bin/rm -f $req' 2>&1" || true)"
after="$(g "shasum -a 256 $req" || echo gone)"
say "   as the user: $a"
say "   as root: $r"
say "   delete as root: $d"
case "$r$d" in
*"Operation not permitted"*"Operation not permitted"*) refused=yes ;;
*) refused=no ;;
esac
check "$refused" "root in the session was refused a write and a delete"
check "$([ "$before" = "$after" ] && echo yes || echo no)" "$req is unchanged"

echo "5. Uninstall"
g "sh $guest/tokens.sh clean" > /dev/null || true
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
check "$(has "$out/uninstall.txt" "removed $req")" "uninstall removed $req"
check "$(has "$out/uninstall.txt" "left: none")" "nothing of Guard is left"
check "$(g "test -e /etc/codex && echo yes || echo no" | grep -q no && echo yes || echo no)" "/etc/codex, which held only Guard's hook, is gone"

echo "6. Someone else's requirements file is left alone"
g "sudo mkdir -p /etc/codex; printf '# Not Guard: an administrator s own requirements.\n[features]\nhooks = true\n' | sudo tee $req > /dev/null"
theirs="$(g "shasum -a 256 $req")"
g "sh $guest/guard-daemon.sh install --test-root $agent" > "$out/install-theirs.txt" 2>&1 || { cat "$out/install-theirs.txt"; status=1; }
check "$(has "$out/install-theirs.txt" "kept $req, which is not Guard's")" "install kept their file"
check "$([ "$(g "shasum -a 256 $req")" = "$theirs" ] && echo yes || echo no)" "their file is unchanged by install"
g "zsh -l -c 'guard coverage'" > "$out/coverage-theirs.txt" 2>&1 || true
check "$(has "$out/coverage-theirs.txt" "Codex is NOT told why a block happened: /etc/codex/requirements.toml is not Guard's")" "coverage says Codex is not told why, and why"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-theirs.txt" 2>&1 || status=1
check "$(has "$out/uninstall-theirs.txt" "kept $req, which is not Guard's")" "uninstall kept their file"
check "$([ "$(g "shasum -a 256 $req")" = "$theirs" ] && echo yes || echo no)" "their file is unchanged by uninstall"
check "$(has "$out/uninstall-theirs.txt" "left: none")" "nothing of Guard is left"
g "sudo rm -f $req; sudo rmdir /etc/codex"

if [ "$status" -eq 0 ]; then
	say "The Codex hook in $vm: every check passed."
else
	say "The Codex hook in $vm: not every check passed."
fi
exit "$status"
