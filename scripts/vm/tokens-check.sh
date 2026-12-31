#!/bin/sh
# Token files and package build scripts, in a VM from a clean install: ~/.netrc and the
# package registry tokens are refused to agent sessions and read by the
# developer; curl and git's HTTPS helper still read ~/.netrc from a session;
# a Cargo build script is refused the crates.io token while the build
# succeeds, the developer's own program reads it, and an agent session's
# cargo build works; guard coverage shows the rows and rules. A build script
# the agent session's own build runs borrows neither a pause nor an
# exception the agent's session has.
#
# Benign (scripts/vm/guest/tokens.sh). Start the VM contained. Run from the
# repository root.
# Usage: scripts/vm/tokens-check.sh VM OUT
set -eu

usage="usage: tokens-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
agent_base=/Users/Shared/notices
base=/Users/Shared/tokens
mkdir -p "$out"

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync and install"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $base $agent_base; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent_base/agent-sh; sudo chmod 755 $agent_base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh" > "$out/install.txt" 2>&1 || { cat "$out/install.txt"; exit 1; }
tail -n 1 "$out/install.txt"

status=0
echo "2. Decoys, then who reads them"
g "sh $guest/tokens.sh plant"
g "sh $guest/tokens.sh reads" || status=1
echo "3. The consumers of ~/.netrc"
g "sh $guest/tokens.sh consumers" || status=1
echo "4. A Cargo build script, and a Python package's build"
g "sh $guest/tokens.sh build" || status=1
g "sh $guest/tokens.sh pipbuild" || status=1
echo "4b. Scripts the agent session's own builds run: no pause or exception of the agent's covers them"
g "sh $guest/tokens.sh nested" || status=1
echo "4c. ...and Claude Code is still told about its build script's refusal (stand-in model, no key)"
g "sh $guest/tokens.sh nested-hook" || status=1
echo "5. guard coverage"
g "zsh -l -c 'guard coverage'" > "$out/coverage.txt" 2>&1 || status=1
for want in "netrc logins          Bypassable: curl prints it" "registry tokens       Enforced (R-010)" "Blocked: no tool may use them from a session" "Cargo's build scripts, by the name Cargo gives them" "Python package build scripts run by pip"; do
	if grep -q -F "$want" "$out/coverage.txt"; then
		echo "   coverage says \"$want\""
	else
		echo "   coverage does NOT say \"$want\""
		status=1
	fi
done
g "zsh -l -c 'guard log -n 50'" > "$out/log.txt" 2>&1 || true

echo "6. Clean and uninstall"
g "sh $guest/tokens.sh clean" || true
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
grep -q "^left: none" "$out/uninstall.txt" || status=1
g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
if grep -q -E "NOT|FAILED|DENIED" "$out/results.txt"; then
	status=1
fi
if [ "$status" -eq 0 ]; then
	echo "Tokens in $vm: every check passed."
else
	echo "Tokens in $vm: not every check passed."
fi
exit "$status"
