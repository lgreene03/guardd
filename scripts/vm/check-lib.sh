#!/bin/sh
# What the host scripts of the input, volume and system settings checks share
# (input-check.sh, volume-check.sh, system-settings-check.sh): to be sourced,
# not run. A check starts a macOS VM's guest scripts over SSH, with Guard
# installed from this tree, and judges by the lines `pass: ` and `FAIL: ` the
# guest wrote. Nothing runs until a function is called.
#
#   check_init VM OUT      the key, the guest's address, `g`, the folders
#   check_contained        the containment check: the guest must not reach the
#                          host, or the run stops
#   check_fresh RULE...    the daemon under test is the tree's own and serves:
#                          the installed guardd is the payload this tree made,
#                          it runs, holds each RULE's name and answers guard
#                          status, or the run stops loudly
#   check_summary NAME FLOOR   the counts of the results, judged by the floor
#
# A floor is the passing cases a whole run has, and a run with fewer fails
# even with no case failing, since one that skipped cases shows less than it
# says. Where a floor is provisional, counted by hand and not confirmed by a
# run, its script says so beside it and the first run's real count is to
# replace it.

check_init() {
	vm="${1:?usage: VM OUT}"
	out="${2:?usage: VM OUT}"
	key="${GUARD_VM_KEY:-$HOME/.ssh/guard_vm_ed25519}"
	ip="$(tart ip "$vm")"
	guest=/Users/admin/guard/scripts/vm/guest
	mkdir -p "$out"
}
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }

check_contained() {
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
}

# check_fresh RULE...: the daemon that is running is a build of this tree and
# serves, or the run stops. guard-daemon.sh makes the payload it installs from
# the tree synced to the guest, so the payload's guardd is the tree's own: the
# program the job runs, the one in the active slot's bundle, must have its
# SHA-256, the process that runs must be that program, its file must
# hold each RULE's name, which a build from before the rule does not, and
# `guard status --json` must answer with the daemon's mode, which a daemon that
# is not serving does not. A check of a rule a stale build does not hold would
# pass or fail for no reason of the rule's, so it is not run.
check_fresh() {
	# The program the job runs, as the guest's slot helper names it.
	program="$(g "/bin/sh -c '. ${guest:-/Users/admin/guard/scripts/vm/guest}/slot.sh; guard_program'")"
	if ! g 'pgrep -x guardd' > /dev/null; then
		echo "STOP: guardd is not running in $vm, so what a check would show is nothing's."
		exit 1
	fi
	built="$(g "shasum -a 256 /Users/admin/guard/target/payload/guardd.app/Contents/MacOS/guardd" | cut -d ' ' -f 1)"
	put="$(g "shasum -a 256 '$program'" | cut -d ' ' -f 1)"
	if [ -z "$built" ] || [ "$built" != "$put" ]; then
		echo "STOP: the program the job runs, ${program:-unknown} (sha256 ${put:-none}), is not the one this tree's payload holds (${built:-none}): install again from the synced tree."
		exit 1
	fi
	running="$(g 'ps -p "$(pgrep -x guardd | head -n 1)" -o comm=')"
	if [ "$running" != "$program" ]; then
		echo "STOP: the guardd that runs is ${running:-unknown}, not the installed $program."
		exit 1
	fi
	for rule in "$@"; do
		if ! g "strings '$program' | grep -q -F '$rule'"; then
			echo "STOP: the installed guardd does not hold $rule, so it is not a build of this tree's rules: sync, install again, and check the build that ran."
			exit 1
		fi
	done
	if ! g '/usr/local/bin/guard status --json' | python3 -I -c 'import json, sys
sys.exit(0 if json.load(sys.stdin).get("mode") else 1)' 2> /dev/null; then
		echo "STOP: guardd runs but does not answer guard status, so it is not serving."
		exit 1
	fi
	echo "$built" > "$out/guardd.sha"
	echo "   guardd $built runs as the installed file, holds $*, and serves"
}

# check_summary NAME FLOOR: print the results' counts and judge them; the
# status of the run is the caller's `status`, which a failure sets.
check_summary() {
	passes="$(grep -c '^pass: ' "$out/results.txt" || true)"
	fails="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
	if [ "${status:-0}" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ "${passes:-0}" -ge "$2" ]; then
		echo "$1 in $vm: every check passed, $passes cases, at least $2 wanted."
	else
		echo "$1 in $vm: not every check passed: $passes passed, ${fails:-0} failed, at least $2 wanted."
		status=1
	fi
}
