#!/bin/sh
# Runs inside the guest as admin, with Guard installed and canaries on,
# the register already holding at least one planted decoy. Proves the
# reconciliation thread's own scheduling, not the noticing-to-plant path:
# a session's own noticing needs the installed daemon's control channel
# to answer `guard canaries reconcile`'s own ask for what was noticed, and
# a configuration file is the only way to serve that channel, so a by-hand
# run with no configuration file can never exercise it. Deleting an
# already-planted decoy and watching it recorded as removed needs none of
# that: `guard canaries reconcile` finds it gone and writes "removed" on
# its own, with no session and no control channel at all, so it is enough
# to show the thread actually ran the command on schedule, by hand, with
# no human or script calling it. Whatever happens, no guardd by hand is
# left running and the installed daemon is loaded again.
# Usage: canary-timer.sh
set -eu
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/canary
res="$base/results"
guardd="$(guard_program)"
guards="/Library/Application Support/Guard/guards.json"
register='/Library/Application Support/Guard/canaries.json'
log="$base/timer.jsonl"
out="$base/timer.err"

say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() { say "FAIL: $*"; }

pick_id() {
	sudo cat "$register" 2> /dev/null | /usr/bin/python3 -I -c '
import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {"canaries": []}
c = next((c for c in r["canaries"] if c["state"] == "planted" and c["kind"] in ("aws", "ssh_key", "env", "token")), None)
print(c["id"] if c else "")
'
}
path_of() {
	sudo cat "$register" 2> /dev/null | /usr/bin/python3 -I -c '
import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {"canaries": []}
c = next((c for c in r["canaries"] if c["id"] == sys.argv[1]), None)
print(c["path"] if c else "")
' "$1"
}
state_of() {
	sudo cat "$register" 2> /dev/null | /usr/bin/python3 -I -c '
import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    r = {"canaries": []}
c = next((c for c in r["canaries"] if c["id"] == sys.argv[1]), None)
print(c["state"] if c else "missing")
' "$1"
}

id="$(pick_id)"
if [ -z "$id" ]; then
	fail "timer: no already-planted decoy found in the register to delete"
	exit 0
fi
path="$(path_of "$id")"
sudo rm -f "$path"

sudo rm -f "$log" "$out"
restored=no
restore() {
	[ "$restored" = yes ] && return 0
	restored=yes
	sudo pkill -TERM -x guardd 2> /dev/null || true
	# Waited for, not assumed, and escalated rather than left running.
	w=0
	while pgrep -x guardd > /dev/null && [ "$w" -lt 10 ]; do
		sleep 1
		w=$((w + 1))
	done
	if pgrep -x guardd > /dev/null; then
		sudo pkill -KILL -x guardd 2> /dev/null || true
		sleep 1
	fi
	if ! sudo launchctl print "system/$(guard_label)" > /dev/null 2>&1; then
		sudo launchctl bootstrap system "$(guard_plist)" 2> /dev/null || fail "timer: could not restore the installed daemon after this check; it is down"
	fi
}
trap restore EXIT
if ! guard_down; then
	fail "timer: a guardd is still running (pid $(pgrep -x guardd | tr '\n' ' ')), so this check is not run"
	exit 0
fi
sudo sh -c "nohup '$guardd' --enforce --credential-boundary --guards '$guards' \
	--log '$log' --run canary-timer --test-reconcile-interval-s 20 \
	< /dev/null > /dev/null 2> '$out' &"
w=0
until sudo grep -q "processes already running" "$out" 2> /dev/null || [ "$w" -ge 60 ]; do
	sleep 0.5
	w=$((w + 1))
done
if ! sudo grep -q "processes already running" "$out" 2> /dev/null; then
	fail "timer: guardd by hand did not start: $(sudo tail -n 2 "$out" 2> /dev/null | tr '\n' ' ')"
	exit 0
fi
warned=no
sudo grep -q -F "test-only flag: the canaries reconcile thread" "$out" && warned=yes
sleep 25
state="$(state_of "$id")"
if [ "$warned" = yes ] && [ "$state" = removed ]; then
	pass "timer: the warned, shortened interval recorded the deleted decoy as removed with no manual reconcile call"
else
	fail "timer: warned=$warned state=$state (expected yes, removed)"
fi
