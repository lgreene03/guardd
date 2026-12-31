#!/bin/sh
# Probe P-VOL-1, with no product code, of what the kernel and Endpoint
# Security say of a volume that is not the Mac's own (scripts/vm/guest/
# volume-probe.sh), run in a macOS VM with Guard not installed, `eslogger`
# and a reader of mounts:
#   images   a disk image of each kind the guest can make, HFS+ and APFS,
#            attached and mounted: the mount's flags, with MNT_REMOVABLE and
#            MNT_LOCAL read out, its type and source, what `diskutil` says of
#            its location, media and ejectability, and whole what eslogger's
#            mount and unmount events carry, the field that names a mount's
#            kind (its disposition) said where it is and as absent where it
#            is not, and the message version
#   network  a mount of this machine's own NFS export on 127.0.0.1, where the
#            guest's NFS server and mount program let one be made
# Each writes lines "fact: KEY = VALUE" to OUT/facts.txt, with the captures it
# made, in OUT/captures. The run fails only for a fault of its own, an eslogger
# that would not start or an image that could not be made at all, and a fact it
# could not read is said as such: what a volume is judged as is decided after
# these are read, on both macOS versions. The development host's own external
# disk is read once by hand (an external SSD there has MNT_REMOVABLE and
# MNT_LOCAL both set, though `diskutil` calls its media fixed); the VMs have no
# disk like it. Nothing here has run in a macOS VM.
#
# Benign by construction: images of a few megabytes with nothing in them, and
# an export of an empty folder to the loopback address alone, removed. Start
# the VM contained (scripts/vm/start-contained.sh). Run from the repository
# root.
# Usage: scripts/vm/volume-probe.sh VM OUT [PROBE...]
#   scripts/vm/volume-probe.sh tahoe-base results/volume-probe-macos26
#   scripts/vm/volume-probe.sh golden-gate-base results/volume-probe-macos27 images
set -eu

PROBES="images network"
usage="usage: volume-probe.sh VM OUT [PROBE...]; probes: $PROBES"
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
todo="${*:-$PROBES}"
for p in $todo; do
	case " $PROBES " in *" $p "*) ;; *)
		echo "volume-probe: no probe $p; the probes are: $PROBES" >&2
		exit 2
		;;
	esac
done
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/volumeprobe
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
		g "sh $guest/volume-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

echo "2. Sync; Guard, if installed, removed; the stand-ins"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/volume-probe.sh setup" || {
	echo "STOP: setup failed"
	exit 1
}

n=2
for p in $todo; do
	n=$((n + 1))
	echo "$n. $p"
	g "sh $guest/volume-probe.sh $p" || status=1
done

echo "$((n + 1)). Fetch the facts and the captures, and clean"
g "cat $base/facts" > "$out/facts.txt"
g "cd $base/work && tar -cf - *.scrubbed.jsonl run-*.out 2> /dev/null" | tar -xf - -C "$out/captures" 2> /dev/null || true
g "sh $guest/volume-probe.sh clean" > "$out/clean.txt" 2>&1 || true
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
	echo "The volume probes in $vm: $facts facts recorded from $want probe(s), none failed. Read them before any step that waits on them is built."
else
	echo "The volume probes in $vm: not every probe ran: $facts facts, ${fails:-0} failure(s)${silent:+, no fact from$silent}."
	status=1
fi
exit "$status"
