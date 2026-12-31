#!/bin/sh
# Probe P-IN-1, with no product code, of what a program that watches the
# screen, the keyboard, the clipboard, the microphone or the camera raises in
# Endpoint Security (scripts/vm/guest/input-probe.sh), run in a macOS VM with
# Guard not installed, `eslogger` and a stand-in that only asks:
#   capture  eslogger xpc_connect iokit_open tcc_modify exec, while a stand-in
#            session runs the screen capture tool, the stand-in's screen and
#            ScreenCaptureKit requests, the pasteboard tools and the stand-in's
#            read, its microphone and camera requests (attempts only: the VMs
#            have neither), an event tap, a posted key and an HID manager:
#            which events each raised, with which XPC service names and I/O
#            Kit classes
#   idle     the I/O Kit and XPC messages a minute with nothing asked
#   tcc      whether a grant written to the privacy database by the recipe the
#            test VMs use, and its removal, raise tcc_modify
# Each writes lines "fact: KEY = VALUE" to OUT/facts.txt, with the captures it
# made, without the environments an exec carries, in OUT/captures. The run
# fails only for a fault of its own, an eslogger that would not start or a
# stand-in that did not build or run, and a fact it could not read is said as
# such: what the batch builds on these facts is decided after they are read,
# on both macOS versions. The volume and the service names of xpc_connect over
# ordinary use are read from the other-process probe (scripts/vm/
# deputy-probe.sh, p52), run in the same VM batch, not measured again here.
# Every probe has run in macOS 26 and 27 VMs.
#
# Benign by construction: a stand-in that asks once and gives up in a few
# seconds, a request nobody answers, one key (F13) that does nothing. Start
# the VM contained (scripts/vm/start-contained.sh). Run from the repository
# root. PROBE_IDLE_S sets the idle window (120 s).
# Usage: scripts/vm/input-probe.sh VM OUT [PROBE...]
#   scripts/vm/input-probe.sh tahoe-base results/input-probe-macos26
#   scripts/vm/input-probe.sh golden-gate-base results/input-probe-macos27 capture
set -eu

PROBES="capture idle tcc"
usage="usage: input-probe.sh VM OUT [PROBE...]; probes: $PROBES"
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
todo="${*:-$PROBES}"
for p in $todo; do
	case " $PROBES " in *" $p "*) ;; *)
		echo "input-probe: no probe $p; the probes are: $PROBES" >&2
		exit 2
		;;
	esac
done
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/inputprobe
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
		g "sh $guest/input-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1 || echo "CLEAN FAILED on exit: $(tail -n 1 "$out/clean-on-exit.txt"); the guest's $base is left, so that clean can be run again" >&2
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

echo "2. Sync; Guard, if installed, removed; the stand-ins"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/input-probe.sh setup" || {
	echo "STOP: setup failed"
	exit 1
}

n=2
for p in $todo; do
	n=$((n + 1))
	echo "$n. $p"
	g "sh $guest/input-probe.sh $p" || status=1
done

echo "$((n + 1)). Fetch the facts and the captures, and clean"
g "cat $base/facts" > "$out/facts.txt"
g "cd $base/work && tar -cf - *.scrubbed.jsonl run-*.out 2> /dev/null" | tar -xf - -C "$out/captures" 2> /dev/null || true
clean_ok=yes
g "sh $guest/input-probe.sh clean" > "$out/clean.txt" 2>&1 || clean_ok=no
cleaned=yes
if [ "$clean_ok" = yes ]; then
	g "sudo rm -r -f $base" || true
else
	status=1
	echo "CLEAN FAILED: $(tail -n 1 "$out/clean.txt"); the guest's $base is left, so that clean can be run again"
fi

grep '^fact: ' "$out/facts.txt" | cut -c 1-600 || true
facts="$(grep -c '^fact: ' "$out/facts.txt" || true)"
fails="$(grep -c '^FAIL: ' "$out/facts.txt" || true)"
# One fact at least from each probe that ran: a probe that wrote none did not run.
want="$(printf '%s\n' $todo | wc -l | tr -d ' ')"
silent=""
for p in $todo; do
	grep -q "^fact: $p\\." "$out/facts.txt" || silent="$silent $p"
done
if [ "$clean_ok" = no ]; then
	echo "The input probes in $vm: $facts facts recorded, but the clean-up failed, so the guest is not as it was found: $out/clean.txt says what is left."
	status=1
elif [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ -z "$silent" ]; then
	echo "The input probes in $vm: $facts facts recorded from $want probe(s), none failed. Read them before any step that waits on them is built."
else
	echo "The input probes in $vm: not every probe ran: $facts facts, ${fails:-0} failure(s)${silent:+, no fact from$silent}."
	status=1
fi
exit "$status"
