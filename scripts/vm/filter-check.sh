#!/bin/sh
# Guardd's channel for the content filter (R-023) on macOS, in a VM, from a
# clean install, as the developer, admin, logged in at the screen, with the
# stand-in filter (filter/standin, signed ad hoc with the filter's identifier)
# in place of the real one, a stand-in agent session (a copy of /bin/bash that
# guardd treats as a Claude Code session's root) and a stand-in install
# script's (scripts/vm/guest/filter.sh). Section A, the only section written:
#   - the installer's wiring: with --network told or on the job declares
#     its slot's local.guard.network.SLOT and the configuration the bare name, with --network off
#     neither;
#   - an agent's ask for an unlisted address told and allowed, a script's
#     dropped with the layer on and allowed with it told, recorded as a
#     refusal that would have been made; the developer's, outside every
#     session, allowed and the decision log as it was; guard log saying the
#     refusal in words;
#   - a token that has gone, and an orphan, judged as the script's; five asks
#     to one host not tripping the tripwire and five hosts tripping it;
#   - four unknown tokens waiting together and the developer's ask answered
#     at once beside them; an ask held across a restart of guardd; the hold's
#     end at eight seconds with guardd stopped; a caller signed with another
#     identifier refused;
#   - with --filter-cdhash the stand-in admitted and a copy re-signed with the
#     same identifier refused; with the identifier alone the copy admitted;
#   - the status saying the layer's switch, and guard coverage saying the
#     filter is not installed, there being no extension.
#
# Sections B and C, the real filter's (--real: activation, both approvals, a
# flow reaching the provider and held, the tokens and names of real tools, a
# VPN's order; --soak HOURS: latency, a 24-hour outside-session client, a
# forced message loss, the stall, boot), need the clones tahoe-filter and
# gate-filter with AMFI off and a person at the console, and are not written:
# this script refuses them anywhere.
#
# Each case fails against a guardd with no channel for the filter, as the
# guest script's header says. Benign: nothing leaves the VM; the stand-in
# sends over a Mach service and connects to nothing. Start the VM contained
# (scripts/vm/start-contained.sh), admin logged in at the screen. Run from the
# repository root, as a program: the file is executable.
# Usage: scripts/vm/filter-check.sh VM OUT
#   scripts/vm/filter-check.sh tahoe-base results/filter-macos26
set -eu

usage="usage: filter-check.sh VM OUT [--real | --soak HOURS]"
vm="${1:?$usage}"
out="${2:?$usage}"
case "${3:-}" in
"") ;;
--real | --soak)
	case $vm in
	tahoe-filter | gate-filter) echo "STOP: sections B and C of the filter's check are not written; nothing is run here." ;;
	*) echo "STOP: $3 needs the AMFI-off clones tahoe-filter and gate-filter, not $vm; nothing is run here." ;;
	esac
	exit 2
	;;
*) echo "$usage"; exit 2 ;;
esac
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/filter-check
run="$(date -u +%Y%m%dT%H%M%SZ)"
# The cases the guest script makes, each a check, and the driver's own: fewer
# passes than this and a step did not run.
FLOOR=35
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
gateway="$(g 'route -n get default 2> /dev/null | awk "/gateway/ {print \$2}"')" || gateway=""
case $gateway in
"" | *[!0-9.]* | *.*.*.*.*)
	echo "STOP: the guest has no default gateway that is an address (\"$gateway\"), so its containment cannot be told. Start it with scripts/vm/start-contained.sh."
	exit 1
	;;
esac
if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "FILTER_RUN=$run sh $guest/filter.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

status=0
step() { g "FILTER_RUN=$run sh $guest/filter.sh $1" || status=1; }
install() { # TAG OPTION...
	i_tag=$1
	shift
	# Taken as installed before it is tried, so that a half-made install is
	# uninstalled on the way out.
	installed=yes
	if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh $*" > "$out/install-$i_tag.txt" 2>&1; then
		cat "$out/install-$i_tag.txt"
		echo "STOP: the $i_tag install failed"
		exit 1
	fi
}
expect() { # FILE TEXT: FILE in OUT says TEXT
	if grep -q -F "$2" "$out/$1"; then
		echo "   $1 says \"$2\""
		g "echo '$1: ok says it' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: FAILED does not say what was expected' >> $base/results"
		status=1
	fi
}

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. The check's folder, the stand-in session, Guard removed if an earlier run left it, the stand-in filter built"
g "sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh; : > $base/results"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-before.txt" 2>&1 || true
step before

echo "4. With --network told"
install told --network told
step told
echo "5. With --network on: a script, an agent, tokens that have gone, the tripwire, the overlap"
install on --network on
step on
echo "6. A restart, the hold, and a caller with another identifier"
step restart
echo "7. The channel pinned by the stand-in's code hash"
hash="$(g "FILTER_RUN=$run sh $guest/filter.sh cdhash" | tr -d ' \r\n')"
case $hash in
*[!0-9a-f]* | "") echo "STOP: the stand-in's code directory hash is not 40 hex digits (\"$hash\")"; exit 1 ;;
esac
[ "${#hash}" -eq 40 ] || { echo "STOP: the stand-in's code directory hash is not 40 hex digits (\"$hash\")"; exit 1; }
install pinned --network on --filter-cdhash "$hash"
step pinned
echo "8. The identifier alone"
install unpinned --network on
step unpinned
echo "9. With --network off"
install off --network off
step off

echo "10. Uninstall"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
expect uninstall.txt "left: none"

echo "11. Clean, and the results"
g "FILTER_RUN=$run sh $guest/filter.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "cat $base/results" > "$out/results.txt"
mkdir -p "$out/run"
g "tar -C $base/run-$run -cf - ." | tar -xf - -C "$out/run"
cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED' "$out/results.txt" || true)"
passed="$(grep -c -E ': ok ' "$out/results.txt" || true)"
echo "   failures: $bad; cases passed: $passed, at least $FLOOR wanted"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -ge "$FLOOR" ]; then
	echo "The filter's channel in $vm: every check passed, $passed cases, at least $FLOOR wanted."
else
	echo "The filter's channel in $vm: not every check passed."
	status=1
fi
exit "$status"
