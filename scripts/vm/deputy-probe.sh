#!/bin/sh
# Probes, with no product code, of what other-process control and the
# system services' work for a session rest on (scripts/vm/guest/deputy-probe.sh),
# run in a macOS VM with Guard not installed, `eslogger` and stand-ins only:
#   p41  what a ptrace attach reaches without a task port, and its message
#   p42  which of Apple's tools ask for a task port, with what event and type
#   p43  task port messages a minute, idle and under an install and a build
#   p51  who is responsible for what launchd, open and an XPC helper start
#   p52  XPC connection messages: volume, and the services a session reaches
#   p53  background task messages, and the fields they carry
#   p54  how the preferences daemon writes the login window's domain
#   p55  the terminal device, TIOCSTI and System Events
#   p54hook  whether a login hook runs, across a reboot (only with --reboot)
# Each writes lines "fact: KEY = VALUE" to OUT/facts.txt, with the captures it
# made, without the environments an exec carries, in OUT/captures. The run
# fails only for a fault of its own, an eslogger that would not start or a
# stand-in that did not run, and a fact it could not read is said as such; what
# a probe shows is to be read before Guard is changed on it. Nothing here has
# run in a macOS VM.
#
# Benign by construction: stand-ins that sleep, and Apple's own tools asked
# about them. Start the VM contained (scripts/vm/start-contained.sh). Run from
# the repository root. PROBE_IDLE_S sets an idle window (120 s; ten minutes
# is PROBE_IDLE_S=600).
# Usage: scripts/vm/deputy-probe.sh [--reboot] VM OUT [PROBE...]
#   scripts/vm/deputy-probe.sh tahoe-base results/deputy-probe-macos26
#   scripts/vm/deputy-probe.sh --reboot golden-gate-base results/deputy-probe-macos27 p54hook
set -eu

PROBES="p41 p42 p43 p51 p52 p53 p54 p55"
usage="usage: deputy-probe.sh [--reboot] VM OUT [PROBE...]; probes: $PROBES p54hook (with --reboot)"
reboot=no
if [ "${1:-}" = --reboot ]; then
	reboot=yes
	shift
fi
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
all="$PROBES"
[ "$reboot" = no ] || all="$all p54hook"
todo="${*:-$PROBES}"
for p in $todo; do
	case " $all " in *" $p "*) ;; *)
		echo "deputy-probe: no probe $p; the probes are: $all" >&2
		exit 2
		;;
	esac
done
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/probe
mkdir -p "$out/captures"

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

status=0
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/deputy-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync; Guard, if installed, removed; the stand-ins"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/deputy-probe.sh setup" || {
	echo "STOP: setup failed"
	exit 1
}

n=2
for p in $todo; do
	n=$((n + 1))
	echo "$n. $p"
	case $p in
	p54hook)
		g "sh $guest/deputy-probe.sh p54hook-set" || status=1
		g 'sudo shutdown -r now' > /dev/null 2>&1 || true
		sleep 8
		i=0
		until g 'true' 2> /dev/null; do
			i=$((i + 1))
			[ "$i" -lt 120 ] || {
				echo "STOP: the guest did not come back"
				exit 1
			}
			sleep 1
		done
		# The automatic login, which a login hook waits for.
		i=0
		until [ "$(g 'stat -f %Su /dev/console' 2> /dev/null)" = admin ] || [ "$i" -ge 120 ]; do
			i=$((i + 1))
			sleep 1
		done
		sleep 10
		g "sh $guest/deputy-probe.sh p54hook-read" || status=1
		;;
	*) g "sh $guest/deputy-probe.sh $p" || status=1 ;;
	esac
done

echo "$((n + 1)). Fetch the facts and the captures, and clean"
g "cat $base/facts" > "$out/facts.txt"
g "cd $base/work && tar -cf - *.scrubbed.jsonl run-*.out p54-*.out p55-owner.out 2> /dev/null" | tar -xf - -C "$out/captures" 2> /dev/null || true
g "sh $guest/deputy-probe.sh clean" > "$out/clean.txt" 2>&1 || true
cleaned=yes
g "sudo rm -r -f $base" || true

grep '^fact: ' "$out/facts.txt" | cut -c 1-600 || true
facts="$(grep -c '^fact: ' "$out/facts.txt" || true)"
fails="$(grep -c '^FAIL: ' "$out/facts.txt" || true)"
# One fact at least from each probe that ran: a probe that wrote none did not run.
want="$(printf '%s\n' $todo | wc -l | tr -d ' ')"
silent=""
for p in $todo; do
	grep -q "^fact: $p\\." "$out/facts.txt" || silent="$silent $p"
done
if [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ -z "$silent" ]; then
	echo "The probes in $vm: $facts facts recorded from $want probe(s), none failed. Read them before any floor or default is set."
else
	echo "The probes in $vm: not every probe ran: $facts facts, ${fails:-0} failure(s)${silent:+, no fact from$silent}."
	status=1
fi
exit "$status"
