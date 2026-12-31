#!/bin/sh
# B1 and B3: more agents recognised, more credentials protected. Checked in
# a VM with the breadth tools installed (scripts/vm/breadth-install.sh) and
# Guard installed from scratch, keeping the programs agent sessions start in
# its log (scripts/vm/guest/breadth.sh):
#   - Gemini CLI, Copilot CLI, OpenCode, Cursor's agent and Aider, each
#     started from the developer's shell with an argument that makes it exit
#     at once, are tagged in the decision log with their own agent kind.
#     No model or account is used: this shows recognition, and real
#     sessions are not tested;
#   - a stand-in agent session's read of each decoy Kubernetes, Docker,
#     Terraform, Google Cloud and Azure credential, and of a decoy Electrum
#     wallet and KeePassXC database (A2, R-019), is refused, Terraform's and
#     kubectl's own reads of theirs from the session are allowed, and the
#     developer reads each;
#   - A3: kubectl started from the session with DYLD_INSERT_LIBRARIES set
#     is refused its decoy;
#   - A1 (R-020): from the stand-in agent session, `security list-keychains`
#     and `git credential-osxkeychain get` run without a refusal, `cp` of the
#     account's own login keychain, which holds nothing real, is refused,
#     and the developer's own `cp` works;
#   - a stand-in Gemini CLI, a small Node script at Gemini CLI's
#     package path started through a link, reads a decoy login itself,
#     relaunches itself as Gemini CLI does and its child reads it, and
#     renews it by a rename, all allowed; its shell's cat of the decoy, and
#     node run by its shell on the same script, are refused under R-011 and
#     recorded; the developer reads it. No real Gemini CLI and no network.
#
# Benign by construction: decoys only, in a disposable account. Start the
# VM contained (scripts/vm/start-contained.sh). Run from the repository
# root.
# Usage: scripts/vm/breadth-check.sh VM OUT
set -eu

usage="usage: breadth-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/breadth
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync and build"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

status=0
cleanup() {
	g "sh $guest/breadth.sh clean" > "$out/clean.txt" 2>&1 || status=1
}
trap cleanup EXIT

echo "3. Install Guard, keeping the programs sessions start, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level sessions" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
g "zsh -l -c 'guard status'" > "$out/status.txt" 2>&1 || status=1

echo "4. The decoys"
g "sh $guest/breadth.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "5. The agents, recognised by their own kinds"
g "sh $guest/breadth.sh agents" || status=1

echo "6. The credentials"
g "sh $guest/breadth.sh credentials" || status=1
g "zsh -l -c 'guard coverage'" > "$out/coverage.txt" 2>&1 || status=1

echo "7. The agents' own logins: a stand-in Gemini CLI"
g "sh $guest/breadth.sh logins" || status=1

echo "8. The Keychain's files"
g "sh $guest/breadth.sh keychain" || status=1

g "cat $base/results" > "$out/results.txt"
bad="$(grep -c -E 'NOT refused|FAILED' "$out/results.txt" || true)"
works="$(grep -c ': works' "$out/results.txt" || true)"
refused="$(grep -c ': refused' "$out/results.txt" || true)"
echo "   works: $works; refused: $refused; failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Breadth in $vm: every check passed."
else
	echo "Breadth in $vm: not every check passed."
	status=1
fi
exit "$status"
