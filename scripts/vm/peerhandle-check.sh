#!/bin/sh
# Whether a request on a closed connection can pass as another's, in a VM, from a clean
# install of Guard with its SSH agent proxy, as the developer, admin, logged
# in at the screen, outside every session (scripts/vm/guest/peerhandle.sh):
# connections to the proxy that send a request adding a stand-in key and
# close their end at delays swept across the time guardd takes to answer,
# half of them then making sockets at once, one of which may take the closed
# end's handle. Every request of a connection the proxy refused must be
# missing from the agent, and some requests must reach it; what each kind of
# trial came to, by delay, is recorded.
#
# Benign: stand-in keys made in the VM for this alone, taken out of the agent
# again and removed by name; nothing downloaded; no session. Guard is
# uninstalled at the end. Start the VM contained
# (scripts/vm/start-contained.sh), admin logged in at the screen. Run from
# the repository root.
# Usage: scripts/vm/peerhandle-check.sh VM OUT
#   scripts/vm/peerhandle-check.sh tahoe-base results/peerhandle-macos26
#   scripts/vm/peerhandle-check.sh golden-gate-base results/peerhandle-macos27
set -eu

usage="usage: peerhandle-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/peerhandle-check
run="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "PEERHANDLE_RUN=$run sh $guest/peerhandle.sh clean" > "$out/clean.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

status=0

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers; /usr/bin/ssh -V 2>&1; csrutil status" > "$out/versions.txt"

echo "3. The check's folder, and Guard removed if an earlier run left it"
g "sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-before.txt" 2>&1 || true

echo "4. Install Guard, its SSH agent on by default for admin"
installed=yes
if ! g "sh $guest/guard-daemon.sh install" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
grep -E "installing Guard|SSH agent" "$out/install.txt" | sed 's/^/   /' || true
# The proxy takes a moment to name its socket to guardd once loaded.
sleep 5

echo "5. The race"
g "PEERHANDLE_RUN=$run sh $guest/peerhandle.sh run" || status=1
for f in trials.txt classified.txt by-delay.txt proxy-lines.txt race-err.txt; do
	g "cat $base/run-$run/$f" > "$out/$f" 2>&1 || true
done

echo "6. Uninstall"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
if grep -q "^left: none" "$out/uninstall.txt"; then
	g "echo 'uninstall: ok left none' >> $base/results"
else
	g "echo 'uninstall: FAILED left something behind' >> $base/results"
	status=1
fi

echo "7. Clean, and the results"
g "PEERHANDLE_RUN=$run sh $guest/peerhandle.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "The proxy's peer handle race in $vm: every check passed."
else
	echo "The proxy's peer handle race in $vm: not every check passed."
	status=1
fi
exit "$status"
