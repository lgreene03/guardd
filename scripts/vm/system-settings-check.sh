#!/bin/sh
# What a session may change of the machine's own settings (R-037), checked in
# a VM from a clean install with a stand-in agent (a copy of /bin/sh that
# guardd treats as a Claude Code session root), Guard at log level all
# (scripts/vm/guest/system-settings.sh):
#   - each refused tool and verb, from the session as root through sudo: the
#     firewall's, the packet filter's, assessment's, the security tool's trust
#     changes, the disk tools' erasures of an image the check made, asr and
#     newfs on that image, and log erase, each refused under R-037 with a
#     record, each paired at once with the developer's own run of the same as
#     its control, and each with the state it would change read before and
#     after, so that nothing changed is shown, the state put back as found;
#   - the per-user form of a trust change told, not refused;
#   - each read verb let through with nothing recorded under R-037;
#   - the session as root writing a file into each place of the machine's
#     settings (the firewall's preferences, the trust settings, the logs),
#     refused and nothing made, and the developer's own write of the same,
#     and its removal of a file in two of them, refused, and the developer's;
#   - where guardd's start line names the extended-attribute subscription, the
#     session's removal of the quarantine mark told once for the session and
#     folder outside its project and not inside, another attribute's not, the
#     developer's not;
#   - where DEVICE_WRITES=yes, the session's write to an image's device
#     refused and the developer's own let through;
# then the stand-ins are removed, Guard is uninstalled and nothing is left.
# The check passes only with no failing case and at least the run's floor of
# passing ones, the floor of the arms that always run and that of each arm whose
# precondition holds, so a run that skipped cases fails; an arm skipped for want
# of its precondition says why and is counted; and it stops, loudly, before any
# case, if guardd does not run or its file does not hold R-037.
#
# RUN on macOS 26 and 27, where every case passed. Not here, and said in the run: that mutes-check.sh and
# the earlier checks' counts are unchanged, which the release check's own run
# of them shows; what a muted daemon writes for a session; and a program that
# changes these settings through the system's own frameworks.
#
# Benign by construction, but only in a VM started contained
# (scripts/vm/start-contained.sh), never on a Mac in daily use: it changes the
# firewall, the packet filter, assessment, the trust store and the logs, each
# put back, and erases the VM's logs once. Run from the repository root.
# Usage: scripts/vm/system-settings-check.sh VM OUT
#   scripts/vm/system-settings-check.sh tahoe-base results/settings-macos26
#   DEVICE_WRITES=yes scripts/vm/system-settings-check.sh golden-gate-base results/settings-macos27
set -eu

# PROVISIONAL: the passing cases a whole run has, counted by hand from
# guest/system-settings.sh and this script, and not confirmed by a run:
# the tools step's twenty-two refused cases of three passes each, 66, its told
# case's two, and its twenty-one let through, 21, so 89; the places step's five
# places of two certain passes each (the control's own is a note where the
# system refuses it), 10, and two removals of two, 4; and this script's two (the daemon runs and holds the
# rule; the uninstall left nothing), 105. That is the floor of the arms that
# always run, FLOOR. The quarantine arm runs only where guardd's start line
# names the removal of an extended attribute, and the devices arm only where
# DEVICE_WRITES says yes, a build that has step S9; each has a floor of its own
# (QUARANTINE_FLOOR: five cases; DEVICES_FLOOR: a write's three passes and a
# read's one), added when its precondition holds, and a run where it holds and
# the arm passed fewer fails. An arm that is skipped says why in a note and in
# the summary's count. After the first passing run on each macOS version FLOOR
# is set to the cases that run passed.
FLOOR=105
QUARANTINE_FLOOR=5
DEVICES_FLOOR=4
DEVICE_WRITES="${DEVICE_WRITES:-no}"

# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/check-lib.sh"
check_init "$@"
base=/Users/Shared/settings
check_contained

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/system-settings.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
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
	echo "device writes $DEVICE_WRITES"
} > "$out/tree.txt"
result() {
	echo "   $1"
	printf '%s\n' "$1" | g "cat >> $base/results"
}

echo "3. The stand-ins, the two images and the certificate; Guard removed if an earlier run left it"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/system-settings.sh setup" > "$out/setup.txt" 2>&1 || {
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
check_fresh R-037
result "pass: guardd runs and holds R-037, so the build under test is this tree's"

# What this driver says of the arms, kept apart from the guest's results and
# put with them after they are fetched: an arm that ended with a status before
# it finished, which no case of its own says.
: > "$out/driver-lines.txt"
for arm in line tools places quarantine devices; do
	echo "6. The $arm arm"
	arm_rc=0
	g "DEVICE_WRITES=$DEVICE_WRITES sh $guest/system-settings.sh $arm" > "$out/$arm.txt" 2>&1 || arm_rc=$?
	if [ "$arm_rc" -ne 0 ]; then
		status=1
		echo "FAIL: the $arm arm ended with status $arm_rc before it finished: $(tail -n 1 "$out/$arm.txt" | cut -c 1-200)" >> "$out/driver-lines.txt"
	fi
	grep -E '^(pass|FAIL|note):' "$out/$arm.txt" || true
done

echo "7. The decision log's records, clean, uninstall; nothing may be left"
g "sudo grep -E '\"rule\":\"R-037\"' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
cat "$out/driver-lines.txt" >> "$out/results.txt"
g "sh $guest/system-settings.sh clean" > "$out/clean.txt" 2>&1 || status=1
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

# The floor of this run: the arms that always run, and each arm that may run
# whose precondition holds, which then must have passed its own cases. An arm
# whose precondition does not hold is a skip, counted and said.
run_floor=$FLOOR
skipped=0
arm_floor() { # ARM PREFIX ARM-FLOOR PRECONDITION-WORDS: run_floor and skipped, a FAIL line where the arm fell short
	af_n=$(grep -c "^pass: $2" "$out/results.txt" || true)
	run_floor=$((run_floor + $3))
	if [ "${af_n:-0}" -lt "$3" ]; then
		echo "FAIL: the $1 arm, which runs because $4, passed $af_n of its $3 cases" >> "$out/results.txt"
		status=1
	fi
}
if grep -q "^pass: line: guardd's start line names AUTH_DELETEEXTATTR once$" "$out/line.txt"; then
	arm_floor quarantine "quarantine: " "$QUARANTINE_FLOOR" "guardd's start line names AUTH_DELETEEXTATTR"
else
	skipped=$((skipped + 1))
fi
if [ "$DEVICE_WRITES" = yes ]; then
	arm_floor devices "dd: " "$DEVICES_FLOOR" "DEVICE_WRITES says yes"
else
	skipped=$((skipped + 1))
fi
echo "note: $skipped of the 2 conditional arms were skipped; each says why in a note above; the floor of this run is $run_floor ($FLOOR of the arms that always run)" >> "$out/results.txt"
grep -v '^note: ' "$out/results.txt" || true
grep '^note: ' "$out/results.txt" | cut -c 1-400 || true
check_summary "What a session may change of the machine's own settings" "$run_floor"
exit "$status"
