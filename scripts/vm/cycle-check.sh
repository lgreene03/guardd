#!/bin/sh
# Installs and uninstalls cleanly.
# One installer puts every part of Guard in place and one uninstaller
# removes it all and writes a receipt (packaging/guard-setup.sh). The check:
# install, self-test, uninstall and a check that nothing is left, ROUNDS
# times in a row (default 20), from a payload built once
# (packaging/make-payload.sh). It is meant for a fresh VM clone; this runs
# in whichever VM it is given, and the results say which.
#
# Benign: the self-test opens only sentinels it places in admin's home. Start
# the VM contained all the same (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/cycle-check.sh VM OUT [ROUNDS]
#   scripts/vm/cycle-check.sh tahoe-base results/cycle
set -eu

usage="usage: cycle-check.sh VM OUT [ROUNDS]"
vm="${1:?$usage}"
out="${2:?$usage}"
rounds="${3:-20}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/cycle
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

echo "2. Sync and build the payload once"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && sh packaging/make-payload.sh target/payload'
g "sw_vers" > "$out/versions.txt"
echo "$vm" > "$out/vm.txt"

echo "3. Remove any earlier install, then note the baseline"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-before.txt" 2>&1 || true
g "sh $guest/cycle.sh baseline"

echo "4. $rounds rounds of install, self-test, uninstall and the check that nothing is left"
status=0
g "sh $guest/cycle.sh rounds $rounds" || status=1
g "sh $guest/cycle.sh codex-kept" || status=1
g "sh $guest/cycle.sh btm-clear" || status=1

echo "5. Fetch the results, the first and last rounds' output, and the last receipt"
g "cat $base/results" > "$out/results.txt"
g "cat $base/codex-?.txt" > "$out/codex-kept.txt" 2> /dev/null || true
for r in 1 "$rounds"; do
	for f in install self-test uninstall; do
		g "cat $base/round-$r/$f.txt" > "$out/round-$r-$f.txt" 2> /dev/null || true
	done
done
g "cat \"\$(ls -t $base/receipts/guard-uninstall-*.txt | head -n 1)\"" > "$out/last-receipt.txt" 2>&1 || true
shaped="$(grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out" | wc -l | tr -d ' ')"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in $out. Remove it before committing."
	exit 1
fi
cat "$out/results.txt"
if [ "$status" -eq 0 ]; then
	echo "Cycle check in $vm: $rounds rounds in a row passed."
else
	echo "Cycle check in $vm: not every round passed."
fi
exit "$status"
