#!/bin/sh
# What guardd's AUTH_SETATTRLIST subscription costs:
# timed loops of setattrlist(2) calls on one file in /tmp, by admin in no
# session (scripts/vm/guest/setattr-cost.pl), with Guard not installed, then
# installed, then not installed again. Two kinds: a call that sets the
# modification time, which guardd's main client answers in its handler, and
# one that sets the creation date, which its worker judges. ROUNDS rounds of
# CALLS calls each, of each kind, in each phase. The summary gives each
# phase's median microseconds a call for each kind, and what Guard added,
# against the mean of the two phases without it. guardd's own counts, from
# the timing line it writes when it stops, are kept in guardd.err.
#
# Changes nothing outside the VM's /tmp and Guard's own install; Guard is
# left uninstalled. Start the VM contained (scripts/vm/start-contained.sh).
# Usage: scripts/vm/setattr-cost.sh VM OUT [CALLS] [ROUNDS]
#   scripts/vm/setattr-cost.sh tahoe-base results/setattr-cost-macos26
set -eu

usage="usage: setattr-cost.sh VM OUT [CALLS] [ROUNDS]"
vm="${1:?$usage}"
out="${2:?$usage}"
calls="${3:-100000}"
rounds="${4:-3}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { g "/bin/sh -c '. $guest/slot.sh; $1'"; }
file=/tmp/guard-setattr-cost.f
repo="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$out"

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

installed=no
cleanup() {
	g "rm -f $file" > /dev/null 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync, and the tree synced"
"$(dirname "$0")/sync.sh" "$vm"
{
	echo "commit $(git -C "$repo" rev-parse HEAD 2> /dev/null || echo unknown)"
	echo "uncommitted $(git -C "$repo" status --porcelain 2> /dev/null | wc -l | tr -d ' ')"
} > "$out/tree.txt"
g "sw_vers" > "$out/versions.txt"
g "sysctl -n hw.ncpu hw.memsize" >> "$out/versions.txt"

echo "3. Guard not installed"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-first.txt" 2>&1 || true
if g "pgrep -x guardd" > /dev/null 2>&1; then
	echo "STOP: guardd still runs in $vm"
	exit 1
fi
g "rm -f $file && touch $file"

status=0
: > "$out/runs.txt"
# measure PHASE: ROUNDS rounds of each kind, appended to runs.txt.
measure() {
	r=1
	while [ "$r" -le "$rounds" ]; do
		for kind in modtime crtime; do
			if line="$(g "perl $guest/setattr-cost.pl $file $calls $kind")"; then
				echo "$1 $line" >> "$out/runs.txt"
			else
				echo "$1 $kind FAILED to run" >> "$out/runs.txt"
				status=1
			fi
		done
		r=$((r + 1))
	done
}

echo "4. Timed, without Guard"
measure off-before
echo "5. Install Guard, then timed with it"
installed=yes
if ! g "sh $guest/guard-daemon.sh install" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
sleep 5
measure on
echo "6. guardd started again, so the one timed writes its timing line"
# timings: how many timing lines guardd.err holds.
timings() { g "sudo grep -c 'guardd: timing:' /Library/Logs/Guard/guardd.err || true" 2> /dev/null; }
before="$(timings)"
g "sudo launchctl kickstart -k system/$(guest_name guard_label)"
n=0
while [ "$(timings)" = "$before" ] && [ "$n" -lt 30 ]; do
	sleep 1
	n=$((n + 1))
done
g "sudo cat /Library/Logs/Guard/guardd.err" > "$out/guardd.err" 2>&1 || true
echo "7. Uninstall Guard, then timed without it again"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
grep -q "^left: none" "$out/uninstall.txt" || status=1
measure off-after

# The median of each phase and kind, and what Guard added against the mean
# of the two phases without it.
awk '
	$4 == "calls" && $8 == "us_a_call" { v[$1 " " $2] = v[$1 " " $2] " " $7 }
	END {
		split("modtime crtime", kinds, " ")
		split("off-before on off-after", phases, " ")
		for (k = 1; k <= 2; k++) {
			for (p = 1; p <= 3; p++) {
				key = phases[p] " " kinds[k]
				n = split(v[key], xs, " ")
				for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (xs[j] + 0 < xs[i] + 0) { t = xs[i]; xs[i] = xs[j]; xs[j] = t }
				m[key] = (n == 0) ? -1 : (n % 2 ? xs[(n + 1) / 2] : (xs[n / 2] + xs[n / 2 + 1]) / 2)
				printf "%s, %s: median %.3f µs a call over %d rounds\n", kinds[k], phases[p], m[key], n
			}
			off = (m["off-before " kinds[k]] + m["off-after " kinds[k]]) / 2
			printf "%s: Guard added %.3f µs a call (%.0f%%) against %.3f µs without it\n", kinds[k], m["on " kinds[k]] - off, (off > 0 ? 100 * (m["on " kinds[k]] - off) / off : 0), off
		}
	}
' "$out/runs.txt" > "$out/summary.txt"
grep -h "guardd: timing:" "$out/guardd.err" | tail -n 1 \
	| sed -n 's/.*; \([0-9]* setattrlist calls answered in the handler, [0-9]* with a creation date judged\).*/guardd counted \1/p' >> "$out/summary.txt" || true
if grep -q "FAILED" "$out/runs.txt"; then
	status=1
fi
cat "$out/summary.txt"
if [ "$status" -eq 0 ]; then
	echo "setattrlist's cost in $vm: measured."
else
	echo "setattrlist's cost in $vm: not every step ran (runs.txt, uninstall.txt)."
fi
exit "$status"
