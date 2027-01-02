#!/bin/sh
# A session's connections, told from its sockets with no content filter
# (R-023), checked in a VM from a clean install with a stand-in agent (a copy
# of /bin/sh that guardd treats as a Claude Code session root) and --network
# told (scripts/vm/guest/connections.sh):
#   - a session's TCP and UDP connection to an address no list names told once,
#     let through, naming the program, each beside the developer's own, which
#     is not recorded at all; an install script's told as one that would have
#     been refused;
#   - one opened and closed at once, by a program that has ended since, told as
#     surely, twenty in a row and one behind two thousand others too; and where
#     a program that uses macOS's own network frameworks connects;
#   - one to a port that makes a service plain, such as a mail server's, told
#     as that in each session, and one to a web server's as any new address;
#   - one to this machine's own loopback, and to its own address, not told;
#   - one to a package host, at an address the guest's own hosts file gives it,
#     recorded and not told, and one to a host that takes uploads told once for
#     the account over two sessions;
#   - an amount a session sent past its limit told once, with the amount, while
#     its connection is open too; one under the limit, and the developer's own,
#     not;
#   - the words of guard log and guard coverage, and what guardd spends on it;
#   - with --network off, nothing told, and guard coverage says so;
# then Guard is uninstalled and nothing is left. Nothing answers at the
# addresses, which are kept for documents (RFC 5737), and nothing is asked of
# a real host: that a registry's address is not told needs a network, and is
# shown on the host alone. The check passes only with no failing case and at
# least FLOOR passing ones.
#
# Start the VM contained (scripts/vm/start-contained.sh). Run from the
# repository root.
# Usage: scripts/vm/connections-check.sh VM OUT
set -eu

# The passing cases a whole run has, counted from guest/connections.sh by
# test-connections-check.sh (two for each of 3 cases, two let through, the
# script, the count, a burst, one abandoned, one unconnected, one
# disguised, three of kinds of service, a look-up, a flood, a program with no socket, an exec, six of
# amounts, three of package hosts, three of words, the cost, two of many descriptors, two off) and here (the daemon
# runs and holds the watch, 1; the uninstall left nothing, 1).
FLOOR=40

# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/check-lib.sh"
check_init "$@"
base=/Users/Shared/connections
check_contained

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/connections.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
{
	echo "commit $(git -C "$repo" rev-parse HEAD 2> /dev/null || echo unknown)"
	echo "uncommitted $(git -C "$repo" status --porcelain 2> /dev/null | wc -l | tr -d ' ')"
} > "$out/tree.txt"
result() {
	echo "   $1"
	printf '%s\n' "$1" | g "cat >> $base/results"
}

echo "3. The stand-ins; Guard removed if an earlier run left it"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/connections.sh setup" > "$out/setup.txt" 2>&1 || {
	cat "$out/setup.txt"
	echo "STOP: setup failed"
	exit 1
}

echo "4. Install Guard with --network told and the stand-in agent"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all --network told" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
echo "5. The daemon under test is this tree's own and serves"
check_fresh guardd-connections
result "pass: guardd runs and reads sessions' connections, so the build under test is this tree's"

echo "6. The cases, each paired with the developer's own"
g "sh $guest/connections.sh cases" > "$out/cases.txt" 2>&1 || status=1
grep -E '^(pass|FAIL|note):' "$out/cases.txt" || true

echo "7. The setting off"
if g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all --network off" > "$out/install-off.txt" 2>&1; then
	g "sh $guest/connections.sh off" > "$out/off.txt" 2>&1 || status=1
	grep -E '^(pass|FAIL|note):' "$out/off.txt" || true
else
	result "FAIL: the install with --network off failed: $(tail -n 1 "$out/install-off.txt")"
	status=1
fi

echo "8. The decision log's records, clean, uninstall; nothing may be left"
g "sudo grep -F '\"rule\":\"R-023\"' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
g "sh $guest/connections.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
if grep -q '^left: none' "$out/uninstall.txt"; then
	echo "pass: the uninstall left nothing" >> "$out/results.txt"
else
	echo "FAIL: the uninstall left something: $(grep '^left:' "$out/uninstall.txt" | head -n 1)" >> "$out/results.txt"
	status=1
fi

grep -v '^note: ' "$out/results.txt" || true
grep '^note: ' "$out/results.txt" | cut -c 1-400 || true
check_summary "Connections" "$FLOOR"
exit "$status"
