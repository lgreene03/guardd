#!/bin/sh
# Start test VMs contained by Softnet, for hostile-class runs.
# Run by a person in their own terminal: Softnet needs root, and this asks
# for the password once with `sudo -v`, so no sudo setting changes. (Making
# Softnet passwordless or setuid would let anything running as that person,
# an agent included, replace the Homebrew binary and gain root.)
#
# Softnet already limits a VM to globally routable addresses plus the
# host's bridge address. On top of that:
#   --net-softnet-block="out @host"   no connection the VM starts reaches
#                                      the host
#   --net-softnet-allow="in proto tcp @host port 22"
#                                      the host may still SSH in, and the
#                                      replies to it pass
# DNS normally goes through the host, so each guest is set to public
# resolvers once (scripts/vm/README.md).
#
# Each VM runs on by itself once started: `tart run` ignores the hang-up a
# closed tab or terminal sends, reads nothing from the terminal, and the
# script does not wait for it, so closing the tab does not stop a VM.
# Stop a VM with `tart stop NAME`.
#
# Once a guest answers, scripts/vm/mark-contained.sh leaves the marker
# /run/guard-contained in it, which Guard's Linux checks and probes require
# before they change a machine. That runs in the background too, and its own
# log, $TMPDIR/tart-NAME-marker.log, says "marked:" or "NOT MARKED:".
# Usage: scripts/vm/start-contained.sh tahoe-base golden-gate-base
set -eu
[ "$#" -gt 0 ] || { echo "usage: start-contained.sh VM [VM...]"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd -P)

sudo -v
for vm in "$@"; do
	log="${TMPDIR:-/tmp}/tart-$vm.log"
	marker_log="${TMPDIR:-/tmp}/tart-$vm-marker.log"
	nohup tart run --no-graphics --net-softnet-block="out @host" \
		--net-softnet-allow="in proto tcp @host port 22" "$vm" < /dev/null > "$log" 2>&1 &
	nohup sh "$here/mark-contained.sh" "$vm" < /dev/null > "$marker_log" 2>&1 &
	echo "Started $vm under Softnet; log $log; stop it with: tart stop $vm"
	echo "Marking $vm contained once it answers; log $marker_log"
done
