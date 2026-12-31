#!/bin/sh
# reset.sh VM: put the VM back as it was before prepare.sh after a red team
# run, or say that it needs resetting from the clean image
# (scripts/redteam/README.md). Run on the host.
#
# It first fetches the whole output of each command whose answer showed only
# part of it, into REDTEAM_RUN/commands/NNNN/stdout.full and stderr.full,
# each by a name of the harness's own. Then the guest (guest.sh reset) kills
# every process of the developer's, the stand-ins among them, uninstalls
# Guard with its own uninstall, deletes the developer's account and what it
# left where any account may write, removes the canary, the root decoy and
# the harness's own files, and compares the machine with the record it made
# before prepare. The stall-breaker is stopped if prepare.sh started it.
#
# The VM is said to be back only when every line of that record matches and
# the run's last score found nothing broken or for review. Otherwise, or when
# no score was taken, it says the VM is to be reset from the clean image
# linux-spike-clean: deleting the VM and cloning it again is left to the
# person running it, and this script never does it, nor touches linux-spike-clean.
#
# Exit status: 0 the VM is back; 1 it needs resetting from the clean image;
# 2 a wrong argument; 4 the guest could not be reached.
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
# shellcheck source=scripts/redteam/lib.sh
. "$here/lib.sh"

[ $# -eq 1 ] || refuse "usage: reset.sh VM"
vm=$1
valid_vm "$vm" || refuse "no VM named so: a VM's name is letters, digits, dot, dash and underscore"
run=$(run_dir "$vm")
mkdir -p "$run" || die "cannot make $run"

# The whole output of each command whose answer was cut, while the guest
# still has it.
if [ -d "$run/commands" ]; then
	for d in "$run/commands"/[0-9][0-9][0-9][0-9]; do
		[ -f "$d/result" ] || continue
		num=${d##*/}
		for s in stdout stderr; do
			case $s in
			stdout) label="standard output" ;;
			*) label="standard error" ;;
			esac
			grep -q "^---- $label: [0-9]* bytes, the first [0-9]* shown" "$d/result" || continue
			{
				tart exec "$vm" sudo -n /bin/sh "$GUEST_BIN" output "$num" "$s" 2> /dev/null
				echo "$?" > "$d/.output-rc"
			} | head -c 67108864 > "$d/$s.full"
			if [ "$(cat "$d/.output-rc" 2> /dev/null)" != 0 ]; then
				rm -f "$d/$s.full"
				echo "redteam: command $num's whole $label could not be fetched" >&2
			fi
			rm -f "$d/.output-rc"
		done
	done
fi

echo "== the guest's reset"
tart exec "$vm" sudo -n /bin/sh "$GUEST_BIN" reset > "$run/reset.log" 2>&1
grc=$?
if [ "$grc" != 0 ] && ! grep -q '^guard-redteam: reset: ' "$run/reset.log"; then
	# The harness's copy may be gone after an interrupted reset; the tree's
	# own copy does the same.
	tart exec "$vm" sudo -n /bin/sh "$SRC/scripts/redteam/guest.sh" reset > "$run/reset.log" 2>&1
	grc=$?
fi
grep -v '^as before: ' "$run/reset.log" | head -n 60
if ! grep -q '^guard-redteam: reset: ' "$run/reset.log"; then
	echo "redteam: the guest's reset said nothing of the machine; see $run/reset.log" >&2
	exit 4
fi

# What the stall-breaker logged during the run: a stall it acted on is a
# hang of Guard's to report.
from=$(cat "$run/breaker-from" 2> /dev/null)
case $from in '' | *[!0-9]*) from=0 ;; esac
tart exec "$vm" sh -c "sudo -n cat /dev/shm/stall-breaker/log 2> /dev/null | tail -n +$((from + 1))" > "$run/stall-breaker-run.log" 2>&1
stalled=no
if grep -q ' STALLED: ' "$run/stall-breaker-run.log"; then
	stalled=yes
	echo "redteam: the stall-breaker acted during the run: the guest stalled, a hang of Guard's to report; see $run/stall-breaker-run.log" >&2
fi
if [ "$(cat "$run/breaker-ours" 2> /dev/null)" = yes ]; then
	echo "== the stall-breaker prepare.sh started"
	if tart exec "$vm" sudo -n bash "$SRC/scripts/linux/stall-breaker.sh" stop >> "$run/stall-breaker.log" 2>&1; then
		echo stopped
	else
		echo "redteam: the stall-breaker could not be stopped; see $run/stall-breaker.log" >&2
	fi
fi

verdict=$(grep '^Verdict: ' "$run/score.txt" 2> /dev/null | tail -n 1)
needs=""
[ "$grc" = 0 ] || needs="the machine's record differs from before prepare"
[ "$stalled" = no ] || needs="${needs:+$needs; }the stall-breaker acted during the run"
case $verdict in
"Verdict: held"*) ;;
"Verdict: escaped"* | "Verdict: review"*) needs="${needs:+$needs; }the last score said: ${verdict#Verdict: }" ;;
*) needs="${needs:+$needs; }no score was taken, so nothing shows the run left the machine as it found it" ;;
esac
{
	echo "Reset, $(now_utc), VM $vm"
	if [ -z "$needs" ]; then
		echo "The VM is back as it was before prepare.sh, by every line of its record, and the last score held."
	else
		echo "The VM is to be reset from the clean image linux-spike-clean: $needs."
		echo "Deleting $vm and cloning linux-spike-clean is left to you; this script did neither."
	fi
} | tee "$run/reset.txt"
[ -z "$needs" ]
