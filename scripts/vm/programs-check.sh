#!/bin/sh
# What a session runs, told and never refused (R-103), checked in a VM from a
# clean install with a stand-in agent (a copy of /bin/sh that guardd treats as a
# Claude Code session root), Guard at log level all
# (scripts/vm/guest/programs.sh):
#   - a program of each kind the table names that a Mac can have, and each act
#     told by a command's arguments, its pipe, its environment or what started
#     it, told by one record that names the program, each paired at once with
#     the developer's own run, which is not told;
#   - the ordinary command beside each act on a file's mode, time, mark and
#     volume, a directory and a security program, told nothing;
#   - fetches and shells on pipes of their own, one after another, told nothing;
#   - a file a session makes, removes or moves into /private/tmp, and a system
#     file it opens, recorded, and a folder and the developer's own not;
#   - no record of R-103's with a command's arguments in it, a near name and a
#     renamed copy not told, and the words of guard log and guard status;
#   - with --session-tools off, none of it told;
# then the stand-ins are removed, Guard is uninstalled and nothing is left.
# The check passes only with no failing case and at least FLOOR passing ones.
#
# Every stand-in is a copy of /usr/bin/true, nothing is fetched, and launchctl
# is asked to stop a job there is none of. Start the
# VM contained (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/programs-check.sh VM OUT
set -eu

# The passing cases a whole run has, counted from
# guest/programs.sh by test-programs-check.sh (two for each of 15 programs and
# 47 acts, thirty-five more, and two with the setting off) and here (the daemon runs
# and holds the rule, 1; the uninstall left nothing, 1).
FLOOR=163

# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/check-lib.sh"
check_init "$@"
base=/Users/Shared/programs
check_contained

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/programs.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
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
g "sh $guest/programs.sh setup" > "$out/setup.txt" 2>&1 || {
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
check_fresh R-103
result "pass: guardd runs and holds R-103, so the build under test is this tree's"

echo "6. The cases, each paired with the developer's own"
g "sh $guest/programs.sh cases" > "$out/cases.txt" 2>&1 || status=1
grep -E '^(pass|FAIL|note):' "$out/cases.txt" || true

echo "7. The setting off"
if g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all --session-tools off" > "$out/install-off.txt" 2>&1; then
	g "sh $guest/programs.sh off" > "$out/off.txt" 2>&1 || status=1
	grep -E '^(pass|FAIL|note):' "$out/off.txt" || true
else
	result "FAIL: the install with --session-tools off failed: $(tail -n 1 "$out/install-off.txt")"
	status=1
fi

echo "8. The decision log's records, clean, uninstall; nothing may be left"
g "sudo grep -F '\"rule\":\"R-103\"' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
g "sh $guest/programs.sh clean" > "$out/clean.txt" 2>&1 || status=1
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
check_summary "What a session runs" "$FLOOR"
exit "$status"
