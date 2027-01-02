#!/bin/sh
# Records of what happened, kept from a session's changes (R-044), checked in a
# VM from a clean install with a stand-in agent (a copy of /bin/sh that guardd
# treats as a Claude Code session root), Guard at log level all
# (scripts/vm/guest/records.sh):
#   - a session's write to a shell's and a tool's history, a mail forwarding
#     file, a mailbox and a mail filter, and its delete, truncation, move, link
#     and replacement of one, its lock against change, a change of its mode or its
#     access list, or move of a folder that holds one: each refused, recorded
#     and without effect, and each paired at once with the developer's own;
#   - a volume mounted over a folder of records refused, and a shell's five
#     refused writes of its history told once;
#   - a file of the same name in a project, one beside a history and a read of
#     one let through, an agent's read of a shell's history told once (R-022)
#     and a shell's own not, and the words of guard log and guard status;
#   - a session's end in the decision log, the package a script claims there
#     and in guard log, and a pause and its end there and in guard log for
#     root alone;
#   - with --traces told, let through and told once; with --traces off, not
#     judged;
# then Guard is uninstalled and nothing is left. The audit log, the record of
# logins and Mail's own folder are not tried. The check passes only with no
# failing case and at least FLOOR passing ones.
#
# Start the VM contained (scripts/vm/start-contained.sh). Run from the
# repository root.
# Usage: scripts/vm/records-check.sh VM OUT
set -eu

# The passing cases a whole run has, counted from guest/records.sh by
# test-records-check.sh (two for each of 15 cases, three let through, a
# mount, a shell's saving, two of a history's reads, two of words, a session's end, two of a claimed package, three of a pause, one told, two off, and two for each of
# 9 secrets and start-up places) and here (the daemon runs and holds the rule,
# 1; the uninstall left nothing, 1).
FLOOR=75

# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/check-lib.sh"
check_init "$@"
base=/Users/Shared/records
check_contained

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/records.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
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
g "sh $guest/records.sh setup" > "$out/setup.txt" 2>&1 || {
	cat "$out/setup.txt"
	echo "STOP: setup failed"
	exit 1
}

echo "4. Install Guard at log level all, with the stand-in agent"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
echo "5. The daemon under test is this tree's own and serves"
check_fresh R-044
result "pass: guardd runs and holds R-044, so the build under test is this tree's"

echo "6. The cases, each paired with the developer's own"
g "sh $guest/records.sh cases" > "$out/cases.txt" 2>&1 || status=1
grep -E '^(pass|FAIL|note):' "$out/cases.txt" || true

echo "7. The setting told, then off"
for setting in told off; do
	if g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all --traces $setting" > "$out/install-$setting.txt" 2>&1; then
		g "sh $guest/records.sh $setting" > "$out/$setting.txt" 2>&1 || status=1
		grep -E '^(pass|FAIL|note):' "$out/$setting.txt" || true
	else
		result "FAIL: the install with --traces $setting failed: $(tail -n 1 "$out/install-$setting.txt")"
		status=1
	fi
done

echo "8. The decision log's records, clean, uninstall; nothing may be left"
g "sudo grep -F '\"rule\":\"R-044\"' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
g "sh $guest/records.sh clean" > "$out/clean.txt" 2>&1 || status=1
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
check_summary "Records of what happened" "$FLOOR"
exit "$status"
