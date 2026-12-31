#!/bin/sh
# The D2 and T3 check: nothing leaves the Mac. With a packet capture that
# names each packet's process running, Guard is used as a developer would:
# status, coverage, exposure,
# the self-test, a block with its notification, the Claude Code hook, an
# exception and a pause, then a minute of the notifier's heartbeats. No
# packet may come from or go to any of Guard's processes, the menu bar app
# among them. A ping on loopback, named in the capture, shows it could have
# seen one.
#
# With HOURS (24 for a capture through a day), the capture runs that long
# instead of a minute: the same use once an hour, then a sample of the
# capture, guardd's pid and the app's, into OUT/hours.txt. guardd must be
# the same process throughout, and the app running.
#
# Benign: a stand-in agent reads a decoy (scripts/vm/guest/notices.sh). Start
# the VM contained. Run from the repository root; for a long run, from a
# copy of it, so edits meanwhile cannot change the script as it runs.
# Usage: scripts/vm/nettrace-check.sh VM OUT [HOURS]
set -eu

usage="usage: nettrace-check.sh VM OUT [HOURS]"
vm="${1:?$usage}"
out="${2:?$usage}"
hours="${3:-0}"
case "$hours" in *[!0-9]*) echo "$usage" >&2; exit 2 ;; esac
# An hour's length in seconds, shorter only to try the loop itself.
hour_s="${NETTRACE_HOUR_SECONDS:-3600}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
agent_base=/Users/Shared/notices
mkdir -p "$out"

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync and install"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $agent_base; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent_base/agent-sh; sudo chmod 755 $agent_base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh" > "$out/install.txt" 2>&1 || { cat "$out/install.txt"; exit 1; }
tail -n 1 "$out/install.txt"

status=0
# Guard used as a developer would. Every step is guarded, so a long run
# carries on past one bad hour and says so.
use_guard() {
	for c in status coverage exposure self-test "log -n 5"; do
		g "zsh -l -c 'guard $c'" > /dev/null 2>&1 || true
	done
	g "sh $guest/notices.sh expect blocked agent cat refused" || status=1
	g "sh $guest/notices.sh hook hook" > /dev/null 2>&1 || true
	g "zsh -l -c 'guard allow /Users/e2/.aws/credentials --tool cat --for 1h'" > /dev/null 2>&1 || status=1
	g "zsh -l -c 'guard revoke /Users/e2/.aws/credentials'" > /dev/null 2>&1 || status=1
	g "zsh -l -c 'guard pause 15m'" > /dev/null 2>&1 || status=1
	g "zsh -l -c 'guard resume'" > /dev/null 2>&1 || status=1
}

echo "2. Capture while Guard is used"
g "sh $guest/nettrace.sh start"
g "sh $guest/notices.sh plant" > /dev/null
use_guard
if [ "$hours" -eq 0 ]; then
	echo "   a minute of heartbeats"
	sleep 60
else
	echo "   $hours hour(s): Guard used once an hour, then sampled"
	guardd0="$(g 'pgrep -x guardd' 2> /dev/null || echo none)"
	: > "$out/hours.txt"
	h=1
	while [ "$h" -le "$hours" ]; do
		sleep "$hour_s"
		use_guard
		guardd="$(g 'pgrep -x guardd' 2> /dev/null || echo none)"
		app="$(g 'pgrep -x Guard' 2> /dev/null | head -n 1 || true)"
		sample="$(g "sh $guest/nettrace.sh sample" 2>&1)" || status=1
		line="$(date -u +%Y-%m-%dT%H:%M:%SZ) hour=$h guardd=$guardd app=${app:-none} $sample"
		echo "   $line"
		echo "$line" >> "$out/hours.txt"
		[ "$guardd" = "$guardd0" ] || status=1
		[ -n "$app" ] || status=1
		h=$((h + 1))
	done
	echo "   guardd was pid $guardd0 at the start"
fi

echo "3. Stop the capture and count"
if g "sh $guest/nettrace.sh stop" > "$out/count.txt" 2>&1; then
	cat "$out/count.txt"
else
	cat "$out/count.txt"
	status=1
fi
g "cat /Users/Shared/nettrace/by-process.txt" > "$out/by-process.txt" 2>&1 || true

echo "4. Uninstall"
g "sh $guest/notices.sh clean" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
grep -q "^left: none" "$out/uninstall.txt" || status=1
if [ "$status" -eq 0 ]; then
	echo "Nettrace in $vm: no packet from or to any of Guard's processes."
else
	echo "Nettrace in $vm: not every check passed."
fi
exit "$status"
