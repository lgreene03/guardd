#!/bin/sh
# guardd's answer to guard-broker's own question,
# checked in a VM: a stand-in asker
# (scripts/vm/guest/broker-asker.c) stands in for guard-broker itself; a
# stand-in helper (scripts/vm/guest/broker-helper.c) stands in for the
# one process it asks about.
#
# Admitted: a stand-in Claude Code session, with the session's own root
# pid matching; the developer's own terminal, in no session; a stand-in
# install-script session; an ad hoc signed copy of the helper named not
# Guard's own, the same signing identifier but a different cdhash; the
# real helper started with --trace-me, reported debugged. For the first
# three, the helper's own identity (its signature, and whether it is
# debugged) is also checked against this run's own independent read of
# the kernel, never trusted from guardd's own answer alone.
#
# Refused, each immediately paired with an admitted control so the cause
# is known by construction, not guessed: the asker run from its own
# build folder, not guard-broker's own path; an impostor asker placed at
# guard-broker's own path, then the real one put back and admission
# shown to work again; the asker run from inside a stand-in session; the
# asker run with --trace-me; the asker run as admin without sudo
# (connect-failed, EACCES, not attributable to the asker check at all);
# the placed asker made setuid root and run without sudo, its own euid 0
# but ruid 501 proving the setup; the asker started with a harmless
# DYLD_ variable.
#
# Run-level: before install, the asker gets connect-failed, ENOENT;
# after install, the answer socket is root's, mode 600, and guardd.json
# holds the configured cdhash.
#
# Benign by construction: the stand-in programs ask only about each
# other, never about a real process; nothing downloaded; nothing deleted
# recursively, so /Users/Shared/broker-answer-check is left in the guest.
# Start the VM contained. Run from the repository root.
# Usage: scripts/vm/broker-answer-check.sh VM OUT
#   scripts/vm/broker-answer-check.sh tahoe-base results/broker-answer-macos26
#   scripts/vm/broker-answer-check.sh golden-gate-base results/broker-answer-macos27
set -eu

usage="usage: broker-answer-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/broker-answer-check
socketpath=/var/run/guard/broker.sock
mkdir -p "$out"

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "sh $guest/broker-answer.sh unplace" > "$out/unplace-on-exit.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. The check's folder and the stand-in session, Guard removed if an earlier run left it"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"

echo "4. Build and sign the stand-in asker and helper"
status=0
if ! g "sh $guest/broker-answer.sh build" > "$out/build.txt" 2>&1; then
	cat "$out/build.txt"
	echo "STOP: the build failed"
	exit 1
fi
cat "$out/build.txt"
asker_cdhash="$(awk '$1 == "broker-asker" {print $2}' "$out/build.txt")"
[ -n "$asker_cdhash" ] || { echo "STOP: the real asker's own cdhash was not found in the build's own output"; exit 1; }

echo "5. Before install: the asker gets connect-failed, ENOENT"
g "sh $guest/broker-answer.sh preinstall" > "$out/preinstall.txt" 2>&1 || status=1
cat "$out/preinstall.txt"
grep -q 'connect-failed errno=2' "$out/preinstall.txt" || { echo "   NOT connect-failed ENOENT before install"; status=1; }

echo "6. Install Guard, with the real asker's own cdhash configured"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --broker-cdhash $asker_cdhash" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

echo "7. After install: the socket is root's, mode 600, and guardd.json holds the configured cdhash"
g "stat -f '%Su %Sp' $socketpath" > "$out/socket-stat.txt" 2>&1 || true
if grep -q '^root srw-------' "$out/socket-stat.txt"; then
	echo "   the socket is root's, mode 600"
else
	echo "   the socket is NOT root's mode 600: $(cat "$out/socket-stat.txt")"
	status=1
fi
g "sudo cat '/Library/Application Support/Guard/guardd.json'" > "$out/guardd.json" 2>&1 || true
if grep -q "\"broker_cdhash\": \"$asker_cdhash\"" "$out/guardd.json"; then
	echo "   guardd.json holds the configured cdhash"
else
	echo "   guardd.json does NOT hold the configured cdhash: $(cat "$out/guardd.json")"
	status=1
fi
g "sudo grep -o 'broker answer socket.*configured' '/Library/Logs/Guard/guardd.err'" > "$out/startup-line.txt" 2>&1 || true
if grep -q 'a cdhash configured' "$out/startup-line.txt"; then
	echo "   guardd's own start line says a cdhash is configured"
else
	echo "   guardd's own start line does NOT say a cdhash is configured: $(cat "$out/startup-line.txt")"
	status=1
fi

echo "8. Place the real asker at guard-broker's own path"
g "sh $guest/broker-answer.sh place" > "$out/place.txt" 2>&1 || status=1

echo "9. Every admitted and refused case"
g "sh $guest/broker-answer.sh cases" > "$out/cases.txt" 2>&1 || status=1
cat "$out/cases.txt"

echo "10. Unplace and uninstall"
g "sh $guest/broker-answer.sh unplace" > "$out/unplace.txt" 2>&1 || status=1
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
grep -q '^left: none' "$out/uninstall.txt" || status=1

echo "11. The results"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED|STOPPED' "$out/results.txt" || true)"
echo "   failures recorded: $bad"

echo "12. Clean"
g "sh $guest/broker-answer.sh clean" > "$out/clean.txt" 2>&1 || true

if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "guardd's answer to guard-broker in $vm: every check passed."
else
	echo "guardd's answer to guard-broker in $vm: not every check passed."
	status=1
fi
exit "$status"
