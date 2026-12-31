#!/bin/sh
# The probes of the macOS content filter in a VM:
# facts the design leaves unverified, each written to a
# file under OUT, none of them a judgement of Guard:
#   F0  the version, SIP, the boot arguments, the developer mode, the list of
#       system extensions
#   F1  what the harness's activate does in a VM with AMFI on, from the
#       checkout's build; the guest is put back with deactivate
#   F2  whether the system extensions developer mode changes F1
#   F5  with the probe build of the filter (filter/build.sh --probe) active, a
#       flow each from curl, git, python3, node, cargo and a stand-in agent's
#       shell: each token's process identifier, whether a name is present,
#       address and port
#   F6  a hundred connections' times through the filter, idle and under load
#   F7  a new flow's fate with the filter not approved, active, disabled,
#       killed and removed
# F3 and F4, turning AMFI off in a guest and the two approvals, are done by a
# person at the guest's own console and are not scripted. Two modes follow them:
#   amfi-on   F0, F1, F2, in a guest as it is, SIP off and AMFI on
#   amfi-off  F0, then F5, F6 and F7 in a clone a person has turned AMFI off
#             in and where they have approved the probe, then what those
#             steps left in the boot arguments and the list
# The probe is activated by hand: the harness refuses to embed it.
#
# Each case fails against a guest where its probe did not run or could not, as
# one where no filter or harness is built records none of the facts.
#
# Benign: nothing of Guard is installed; the harness and the filter are built in
# the guest and never run on the development host; one server on the guest's own
# address, port 8089. Start the guest contained (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/netfilter-probe.sh VM OUT amfi-on|amfi-off
#   scripts/vm/netfilter-probe.sh tahoe-base results/netfilter-probe-on-macos26 amfi-on
set -eu

usage="usage: netfilter-probe.sh VM OUT amfi-on|amfi-off"
vm="${1:?$usage}"
out="${2:?$usage}"
mode="${3:?$usage}"
case $mode in amfi-on | amfi-off) ;; *) echo "$usage"; exit 2 ;; esac
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/netfilter-probe
run="$(date -u +%Y%m%dT%H%M%SZ)"
# The cases the guest makes in each mode, each a check, and the driver's own:
# fewer passes than this and a step did not run.
FLOOR_ON=16
FLOOR_OFF=25
case $mode in amfi-on) FLOOR=$FLOOR_ON ;; *) FLOOR=$FLOOR_OFF ;; esac
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
gateway="$(g 'route -n get default 2> /dev/null | awk "/gateway/ {print \$2}"')" || gateway=""
case $gateway in
"" | *[!0-9.]* | *.*.*.*.*)
	echo "STOP: the guest has no default gateway that is an address (\"$gateway\"), so its containment cannot be told. Start it with scripts/vm/start-contained.sh."
	exit 1
	;;
esac
if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

cleanup() {
	g "NFP_RUN=$run sh $guest/netfilter-probe.sh clean" > "$out/clean.txt" 2>&1 || true
}
trap cleanup EXIT

status=0
step() { g "NFP_RUN=$run sh $guest/netfilter-probe.sh $1" || status=1; }
expect() { # FILE TEXT: FILE in OUT says TEXT
	if grep -q -F "$2" "$out/$1"; then
		echo "   $1 says \"$2\""
		g "echo '$1: ok says it' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: FAILED does not say what was expected' >> $base/results"
		status=1
	fi
}

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base"

echo "3. F0, the facts of the guest, and the harness built"
step before
if [ "$mode" = amfi-on ]; then
	echo "4. F1, activate with AMFI on, and the guest put back"
	step f1
	echo "5. F2, the system extensions developer mode"
	step f2
else
	echo "4. F5, one flow from each tool, with the probe active"
	step f5
	echo "5. F6, a hundred connections' times, idle and under load"
	step f6
	echo "6. F7, a flow with the filter in each state"
	step f7
	echo "7. What the steps done by hand left"
	step owner
fi

echo "8. Clean, and the results"
g "NFP_RUN=$run sh $guest/netfilter-probe.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "cat $base/results" > "$out/results.txt"
mkdir -p "$out/run"
g "tar -C $base/run-$run -cf - ." | tar -xf - -C "$out/run"
expect run/F0.txt "ProductVersion"
g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED' "$out/results.txt" || true)"
passed="$(grep -c -E ': ok ' "$out/results.txt" || true)"
echo "   failures: $bad; cases passed: $passed, at least $FLOOR wanted"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -ge "$FLOOR" ]; then
	echo "The filter's probes ($mode) in $vm: every check passed, $passed cases, at least $FLOOR wanted."
else
	echo "The filter's probes ($mode) in $vm: not every check passed."
	status=1
fi
exit "$status"
