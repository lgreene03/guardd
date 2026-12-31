#!/bin/sh
# Uninstall Guard the moment SSH answers after a reboot, ROUNDS times, while
# the automatic login may still be under way. Just after a boot the console
# and loginwindow can still be root's while launchd already holds the user's
# login jobs; on macOS 26 an uninstall then can leave the notifier and the
# menu bar app running. Each round says who held the console just before,
# how many jobs the uninstall stopped, and what it left; every round must
# leave nothing. A round only tests the race when root held the console, so
# the check fails if no round did.
#
# Benign by construction: install, reboot, uninstall. Start the VM contained
# all the same (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/reboot-uninstall-check.sh VM OUT [ROUNDS]   (default 5)
set -u

usage="usage: reboot-uninstall-check.sh VM OUT [ROUNDS]"
vm="${1:?$usage}"
out="${2:?$usage}"
rounds="${3:-5}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=3 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/reboot-uninstall
mkdir -p "$out"
: > "$out/results.txt"

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync, and a stand-in agent"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"

echo "3. Install, reboot, uninstall at once; $rounds round(s)"
bad=0
hit=0
r=1
while [ "$r" -le "$rounds" ]; do
	if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install-$r.txt" 2>&1; then
		tail -n 5 "$out/install-$r.txt"
		echo "STOP: the install failed"
		exit 1
	fi
	g 'sudo shutdown -r now' > /dev/null 2>&1 || true
	sleep 8
	i=0
	until g 'true' 2> /dev/null; do
		i=$((i + 1))
		[ "$i" -lt 120 ] || { echo "STOP: the guest did not come back"; exit 1; }
		sleep 1
	done
	g "echo console uid \$(stat -f %u /dev/console), loginwindow uid \$(ps -axo uid=,comm= | awk '\$2 ~ /loginwindow\$/ {print \$1}' | tr '\n' ' '); sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-$r.txt" 2>&1
	who="$(head -n 1 "$out/uninstall-$r.txt")"
	left="$(grep '^left:' "$out/uninstall-$r.txt" || echo 'left: (no line)')"
	stops="$(grep -c '^stopped the' "$out/uninstall-$r.txt" || true)"
	echo "   round $r: $who; $stops stop line(s); $left" | tee -a "$out/results.txt"
	case "$who" in *"console uid 0"*) hit=$((hit + 1)) ;; esac
	[ "$left" = "left: none" ] || bad=$((bad + 1))
	r=$((r + 1))
done
g "sudo rm -rf $base" || true

echo "   uninstalled while root held the console: $hit of $rounds" | tee -a "$out/results.txt"
if [ "$bad" -ne 0 ]; then
	echo "Uninstall after a reboot in $vm: something left in $bad of $rounds round(s)." | tee -a "$out/results.txt"
elif [ "$hit" -eq 0 ]; then
	echo "Uninstall after a reboot in $vm: NOT TESTED, root never held the console in $rounds round(s); run more rounds." | tee -a "$out/results.txt"
else
	echo "Uninstall after a reboot in $vm: nothing left in any of $rounds round(s), $hit of them in the race." | tee -a "$out/results.txt"
fi
[ "$bad" -eq 0 ] && [ "$hit" -gt 0 ]
