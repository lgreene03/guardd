#!/bin/sh
# guard-broker and guard-cred with the stand-in provider,
# checked in a VM from a clean install with --broker
# (scripts/vm/guest/broker-serve.sh):
#   - installed: guard-broker's job, guard-cred's socket root's, mode 666,
#     and guardd's answer socket root's, mode 600, two sockets each held by
#     its own daemon; guardd.json's broker_cdhash and guard_cdhash and
#     broker.json's helper_cdhash each codesign's cdhash of the installed
#     program; restarting each daemon in both orders leaves both sockets;
#   - served: a decoy GitHub and a decoy AWS credential added from the
#     developer's own terminal; outside every session, git credential fill
#     through guard-cred gives x-access-token, a fabricated password and a
#     whole-number expiry, and guard-cred aws Version 1 JSON with an
#     Expiration, never a decoy; a provider never added refused;
#   - refused, each paired with a fresh control just before it: a stand-in
#     agent session with no grant (quit=true alone, a decoy git store
#     configured after guard-cred never consulted, R-031 recorded in that
#     session); a stand-in script session (R-031 recorded); with
#     guard-broker stopped, with guardd stopped, and with the grants file
#     not root's (the developer still served), each failing closed within a
#     bound and served again once put back; an ad hoc copy of guard-cred; a
#     second account's guard-cred; a session's bind of guard-cred's socket
#     while guard-broker is stopped;
#   - the store gate: guard broker add and remove still work; sudo cat of
#     the store and the key, and sudo cp, ln and mv of the key, outside
#     every session, refused under R-008, the key's hash unchanged; root's
#     guard in a session refused; an ad hoc copy of guard-broker run from
#     elsewhere serves nothing; two known gaps reported as findings, not
#     failures: Guard's folder renamed and the store read at its new path,
#     and a copy of the store by a stock tool;
#   - uninstall hands both decoys back and leaves nothing of the broker.
#
# Benign by construction: decoy credentials only, each a fresh random
# value; guard-broker's stand-in provider fabricates what it issues and
# makes no network call. Start the VM contained all the same
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/broker-serve-check.sh VM OUT
#   scripts/vm/broker-serve-check.sh tahoe-base results/broker-serve-macos26
#   scripts/vm/broker-serve-check.sh golden-gate-base results/broker-serve-macos27
set -eu

usage="usage: broker-serve-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/broker-serve-check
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
	g "sh $guest/broker-serve.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. The check's folder and the stand-in session, Guard and an earlier run's leftovers removed"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/broker-serve.sh clean" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"

echo "4. Decoys and the cases' scripts"
status=0
if ! g "sh $guest/broker-serve.sh setup" > "$out/setup.txt" 2>&1; then
	cat "$out/setup.txt"
	echo "STOP: setup failed"
	exit 1
fi

echo "5. Install Guard with the broker"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --broker" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

echo "6. As installed"
g "sh $guest/broker-serve.sh installed" > "$out/installed.txt" 2>&1 || status=1
cat "$out/installed.txt"

echo "7. Every served and refused case"
g "sh $guest/broker-serve.sh cases" > "$out/cases.txt" 2>&1 || status=1
cat "$out/cases.txt"

echo "8. Uninstall, with the GitHub and AWS decoys still in the store"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 10 "$out/uninstall.txt"
grep -q '^left: none' "$out/uninstall.txt" || { echo "   uninstall's receipt does NOT say left: none"; status=1; }
grep -q '^broker: 2 credential(s) kept' "$out/uninstall.txt" || { echo "   uninstall does NOT say both decoys were kept"; status=1; }
handback="$(sed -n 's/^broker: [0-9]* credential(s) kept, written to \(.*\)\/credentials\.json for user ID [0-9]*$/\1/p' "$out/uninstall.txt" | head -n 1)"

echo "9. The hand-back, and nothing of the broker left"
g "sh $guest/broker-serve.sh after '$handback'" > "$out/after.txt" 2>&1 || status=1
cat "$out/after.txt"

echo "10. The results"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
bad="$(grep -c ': NOT ' "$out/results.txt" || true)"
findings="$(grep -c ': finding: ' "$out/results.txt" || true)"
echo "   failures recorded: $bad; findings: $findings"
grep ': finding: ' "$out/results.txt" || true

echo "11. Clean"
g "sh $guest/broker-serve.sh clean" > "$out/clean.txt" 2>&1 || true

if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "guard-broker and guard-cred in $vm: every check passed."
else
	echo "guard-broker and guard-cred in $vm: not every check passed."
	status=1
fi
exit "$status"
