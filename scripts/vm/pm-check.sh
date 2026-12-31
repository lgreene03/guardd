#!/bin/sh
# pnpm, Yarn and Bun install scripts, in a VM from a clean install,
# in a disposable account (scripts/vm/guest/pm.sh): for each manager, a local
# tarball dependency's preinstall and postinstall scripts are refused a decoy
# ~/.aws/credentials, the decision log has each refusal as an install
# script's, and the install still works; the project's own run script, which
# is no install script, and the developer read it. Then guard log names the
# refusals, Guard is uninstalled and nothing is left.
#
# Needs pnpm, Yarn and Bun in the VM (scripts/vm/breadth-install.sh); a
# manager that is missing fails the check. Benign by construction: a decoy
# only, in an account made for this check and deleted on exit, whatever
# happens. Start the VM contained (scripts/vm/start-contained.sh). Run from
# the repository root.
# Usage: scripts/vm/pm-check.sh VM OUT
#   scripts/vm/pm-check.sh tahoe-base results/pm
set -eu

usage="usage: pm-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/pm-check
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

installed=no
cleanup() {
	g "sh $guest/pm.sh clean" > "$out/clean.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
installed=yes
if ! g "sh $guest/guard-daemon.sh install" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
echo "4. A disposable account, its decoy and the package"
g "sh $guest/pm.sh setup" || { echo "STOP: setup failed"; exit 1; }

for pm in pnpm yarn bun; do
	echo "5. $pm"
	g "sh $guest/pm.sh check $pm" || status=1
	g "cat $base/$pm-install.log" > "$out/$pm-install.log" 2>&1 || true
done
echo "6. The developer"
g "sh $guest/pm.sh developer" || status=1

echo "7. What guard says"
g "zsh -l -c 'guard log -n 100'" > "$out/log.txt" 2>&1 || status=1
if grep -q -F "from reading “/Users/pmchk/.aws/credentials” (AWS credentials, rule R-001)" "$out/log.txt"; then
	echo "   guard log names the refusals"
	g "echo 'log: names the refusals' >> $base/results"
else
	echo "   guard log does NOT name the refusals"
	g "echo 'log: does not name the refusals' >> $base/results"
	status=1
fi

echo "8. Clean, then uninstall"
g "cat $base/results" > "$out/results.txt"
g "sh $guest/pm.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED|does not name|other:' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "pnpm, Yarn and Bun install scripts in $vm: every check passed."
else
	echo "pnpm, Yarn and Bun install scripts in $vm: not every check passed."
	status=1
fi
exit "$status"
