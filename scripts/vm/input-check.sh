#!/bin/sh
# What a session may ask of the screen, the clipboard and a password prompt
# (R-021's new form, R-018, R-035), checked in a VM from a clean install with a
# stand-in agent (a copy of /bin/sh that guardd treats as a Claude Code session
# root) and an install script's session made as npm's lifecycle variable makes
# one (scripts/vm/guest/input.sh), Guard at log level all:
#   - an agent's osascript that asks for an answer with the typing hidden, that
#     asks for administrator privileges, and that does either as the second of
#     two -e, refused under R-021 with its text kept in the record, each paired
#     at once with the developer's own run of the same, which is not refused;
#   - an agent's plain dialog and notification told under R-018, not refused;
#   - an install script's osascript refused under R-021, its record keeping no
#     script;
#   - an agent's screencapture and pbpaste told under R-035, an install script's
#     refused, and the developer's own run of each not refused and no
#     record of a session's; an unchanged copy of pbpaste elsewhere refused to
#     the script, a copy signed ad hoc under the same identifier not taken for
#     the tool;
#   - a program of an agent's and of a script's own told under R-035 for
#     reaching the screen, the clipboard and the keyboard by the system's own
#     calls, once in a session, with pbcopy and ordinary commands not told;
#   - a program of an agent's own told under R-018 for connecting to a stand-in
#     for another application's helper that runs as root, once in a session and
#     never refused, with the developer's own connection not told, and the
#     stand-in stopped and taken away however the cases end;
#   - the same for connecting to a stand-in for a container engine, a program
#     listening where Colima does in the account's home (no engine is
#     installed);
# then the stand-ins are removed, Guard is uninstalled and nothing is left.
# The check passes only with no failing case and at least FLOOR passing ones,
# so a run that skipped cases fails; and it stops, loudly, before any case, if
# guardd does not run or its file does not hold R-021's new form and R-035.
#
# Not here, and said in the run: the microphone, the camera and a tap on key
# presses, for which the probe (scripts/vm/input-probe.sh) shows no event of
# their own. boundary-check.sh and terminal-check.sh
# are run beside this one, their R-021 and R-018 cases at their own counts.
#
# Benign by construction: dialogs that give up in a few seconds, a screenshot
# of the guest, a clipboard read. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/input-check.sh VM OUT
#   scripts/vm/input-check.sh tahoe-base results/input-macos26
#   scripts/vm/input-check.sh golden-gate-base results/input-macos27
set -eu

# The passing cases a whole run has, counted from guest/input.sh (nineteen
# paired cases, two each, 38; the script's record that keeps no script, 1; the
# ad hoc copy, 1; told once, 1; pbcopy, 1; ordinary commands, 1; the helper's
# developer, told once and taken away, 3; the engine's the same, 3) and this
# script (the daemon runs and holds the rules, 1; the uninstall left nothing,
# 1). Every one passed on macOS 26 and 27.
FLOOR=51

# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/check-lib.sh"
check_init "$@"
base=/Users/Shared/input
check_contained

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/input.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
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
g "sh $guest/input.sh setup" > "$out/setup.txt" 2>&1 || {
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
check_fresh R-021 R-035
result "pass: guardd runs and holds R-021 and R-035, so the build under test is this tree's"

echo "6. The cases, each paired with the developer's own"
g "sh $guest/input.sh cases" > "$out/cases.txt" 2>&1 || status=1
grep -E '^(pass|FAIL|note):' "$out/cases.txt" || true

echo "7. The decision log's records, clean, uninstall; nothing may be left"
g "sudo grep -E '\"rule\":\"R-(021|018|035)\"' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
g "sh $guest/input.sh clean" > "$out/clean.txt" 2>&1 || status=1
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
check_summary "What a session may ask of the screen, the clipboard and a password prompt" "$FLOOR"
exit "$status"
