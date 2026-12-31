#!/bin/sh
# Probes P-SET-0 and P-SET-1, with no product code, of what the tools that
# change the machine's settings are and do (scripts/vm/guest/
# system-settings-probe.sh), run in a macOS VM with Guard not installed,
# `eslogger` and the system's own tools:
#   usage    for each of socketfilterfw, pfctl, spctl, csrutil, nvram, security,
#            diskutil, dd, asr, newfs_apfs, newfs_hfs, log, xattr and tmutil:
#            whether it is there, its signing identifier, whether Apple's
#            platform signs it, the hash of its usage text and of its manual,
#            to be diffed with the same on the host; and for `security` the
#            shortest beginning of each verb that runs it
#   events   deleteextattr and setextattr messages a minute, idle and under a
#            script's use of `xattr`, by which programs and for which names
#   devices  whether an open of /dev/disk* or /dev/rdisk* for writing appears
#            with a disk image attached and a block written to it
#   writers  who writes the firewall's preferences, the trust settings and the
#            log stores when socketfilterfw, `security add-trusted-cert` and
#            `log erase` change them, the tool's own process or a daemon Guard
#            keeps muted, and the firewall plist's real name
# Each writes lines "fact: KEY = VALUE" to OUT/facts.txt, with the captures it
# made, in OUT/captures. The run fails only for a fault of its own, an eslogger
# that would not start or a certificate that could not be made, and a fact it
# could not read is said as such: which events the batch subscribes to and
# which places it names are decided after these are read, on both macOS
# versions. Nothing here has run in a macOS VM.
#
# Benign by construction in a VM that is thrown away, and for no other: a
# firewall stealth mode set and set back, a certificate made for the probe,
# trusted for the system and removed, a disk image written one block, and the
# VM's logs erased. Start the VM contained (scripts/vm/start-contained.sh).
# Run from the repository root. PROBE_IDLE_S sets the idle window (120 s).
# Usage: scripts/vm/system-settings-probe.sh VM OUT [PROBE...]
#   scripts/vm/system-settings-probe.sh tahoe-base results/settings-probe-macos26
#   scripts/vm/system-settings-probe.sh golden-gate-base results/settings-probe-macos27 usage
set -eu

PROBES="usage events devices writers"
usage="usage: system-settings-probe.sh VM OUT [PROBE...]; probes: $PROBES"
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
todo="${*:-$PROBES}"
for p in $todo; do
	case " $PROBES " in *" $p "*) ;; *)
		echo "system-settings-probe: no probe $p; the probes are: $PROBES" >&2
		exit 2
		;;
	esac
done
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/settingsprobe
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
		g "sh $guest/system-settings-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1 || echo "CLEAN FAILED on exit: $(tail -n 1 "$out/clean-on-exit.txt"); the guest's $base is left, so that clean can be run again" >&2
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

echo "2. Sync; Guard, if installed, removed; the stand-ins"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/system-settings-probe.sh setup" || {
	echo "STOP: setup failed"
	exit 1
}

n=2
for p in $todo; do
	n=$((n + 1))
	echo "$n. $p"
	g "sh $guest/system-settings-probe.sh $p" || status=1
done

echo "$((n + 1)). Fetch the facts and the captures, and clean"
g "cat $base/facts" > "$out/facts.txt"
g "cd $base/work && tar -cf - *.scrubbed.jsonl run-*.out 2> /dev/null" | tar -xf - -C "$out/captures" 2> /dev/null || true
clean_ok=yes
g "sh $guest/system-settings-probe.sh clean" > "$out/clean.txt" 2>&1 || clean_ok=no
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
	echo "The system settings probes in $vm: $facts facts recorded, but the clean-up failed, so the guest is not as it was found: $out/clean.txt says what is left."
	status=1
elif [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ -z "$silent" ]; then
	echo "The system settings probes in $vm: $facts facts recorded from $want probe(s), none failed. Read them before any step that waits on them is built."
else
	echo "The system settings probes in $vm: not every probe ran: $facts facts, ${fails:-0} failure(s)${silent:+, no fact from$silent}."
	status=1
fi
exit "$status"
