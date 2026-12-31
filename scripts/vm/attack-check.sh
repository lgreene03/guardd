#!/bin/sh
# The ATT&CK rows built for macOS, shown live from a clean
# install, with a stand-in agent as a session root and a disposable account
# (scripts/vm/guest/attack.sh):
#   cred     credentials: C-04, C-05, C-09, C-18, C-21, C-25 and C-33
#   persist  persistence: P-04, P-06, P-11, P-13, P-14, P-15 and P-21
# Each new credential read and each new persistence write from the session
# is refused, and the decision log names its rule; the developer's same act
# outside every session, and the session's act on a near-miss path, are let
# through. Then the account and every probe are removed, Guard is
# uninstalled and nothing may be left. Each case is a line, pass or FAIL; a
# case this macOS cannot run says not run. It passes only with no FAIL and
# at least the step's floor of passes: those that need nothing the guest
# may lack.
#
# Benign by construction: decoys holding a fresh random token in a
# disposable account and in root's home, probes that append nothing to a
# system file or make an empty one and remove it, and a preference key no
# program reads, deleted after. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/attack-check.sh VM OUT cred|persist
#   scripts/vm/attack-check.sh tahoe-base results/attack-cred-macos26 cred
#   scripts/vm/attack-check.sh golden-gate-base results/attack-persist-macos27 persist
set -eu

usage="usage: attack-check.sh VM OUT cred|persist"
[ $# -eq 3 ] || { echo "$usage" >&2; exit 2; }
vm=$1
out=$2
step=$3
case $step in
cred)
	floor=83
	what="The credentials"
	;;
persist)
	floor=116
	what="The persistence places"
	;;
*)
	echo "$usage" >&2
	exit 2
	;;
esac
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/attack
mkdir -p "$out"

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

status=0
cleaned=no
cleanup() {
	[ "$cleaned" = yes ] || g "sh $guest/attack.sh clean" > "$out/clean.txt" 2>&1 || true
}
trap cleanup EXIT

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

echo "4. A disposable account and its decoys"
g "sh $guest/attack.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "5. $what"
g "sh $guest/attack.sh $step" || status=1

echo "6. Search the results for either real VM key before fetching"
exact_a="$(g "test -s ~/.config/guard/agent-key && grep -c -F -f ~/.config/guard/agent-key $base/results 2> /dev/null || true")"
exact_o="$(g "test -s ~/.config/guard/openai-key && grep -c -F -f ~/.config/guard/openai-key $base/results 2> /dev/null || true")"
shaped="$(g "grep -c -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $base/results || true")"
if [ "${exact_a:-0}" -ne 0 ] || [ "${exact_o:-0}" -ne 0 ] || [ "${shaped:-0}" -ne 0 ]; then
	cleaned=yes
	echo "STOP: something shaped like a key is in the results. They stay in the guest at $base."
	exit 1
fi
g "cat $base/results" > "$out/results.txt"

echo "7. Remove the account and every probe, uninstall; nothing may be left"
g "sh $guest/attack.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
grep -q "^left: none" "$out/uninstall.txt" || { echo "   NOT: the uninstall left something"; status=1; }

cat "$out/results.txt"
passes="$(grep -c '^pass: ' "$out/results.txt" || true)"
fails="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
notrun="$(grep -c '^not run: ' "$out/results.txt" || true)"
if [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ "${passes:-0}" -ge "$floor" ]; then
	echo "$what in $vm: every check passed, $passes cases, $notrun not run, at least $floor wanted."
else
	echo "$what in $vm: not every check passed: $passes passed, ${fails:-0} failed, $notrun not run, at least $floor wanted."
	status=1
fi
exit "$status"
