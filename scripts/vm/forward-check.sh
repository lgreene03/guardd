#!/bin/sh
# Forwarding blocks to the unified log (guard-setup install
# --forward-blocks), checked in
# a VM from a clean install, with a stand-in agent as a session root and a
# disposable account (scripts/vm/guest/forward.sh):
#   - installed without the option, the configuration says off, and blocks
#     reach no line from guardd;
#   - installed with --forward-blocks, one forwarding_started line for the
#     run, naming the run's ID and guardd's version; every block has one
#     line, read back by admin without sudo through log show and the
#     collector's predicate, whole, its keys in order, its values the block
#     history's; a name with a quotation mark, a backslash, a line break and
#     invisible characters reads back whole, escaped; a path longer than a
#     line keeps is cut keeping its start and end;
#   - a standard account is refused the log, or shown no line;
#   - a line another program logs under local.guard and blocks carries that
#     program's path, and the collector's predicate leaves it out;
#   - 200 refused reads in one session: lines held back past the burst,
#     each counted in a suppressed line, and every block forwarded or
#     counted, never both;
#   - after launchctl kickstart -k, a start line for the new run, and the
#     block numbers carry on;
#   - an upgrade with neither option keeps forwarding on; one with
#     --no-forward-blocks turns it off, and blocks reach no line again;
# then the account, its files and the small program are deleted, after the
# results are searched for the VM's keys and copied to OUT. Guard is left
# installed with forwarding off, as the history and terminal checks leave it.
#
# Benign by construction: decoys with a fresh random token, in a disposable
# account. Start the VM contained (scripts/vm/start-contained.sh). Run from
# the repository root.
# Usage: scripts/vm/forward-check.sh VM OUT
#   scripts/vm/forward-check.sh tahoe-base results/forward-macos26
#   scripts/vm/forward-check.sh golden-gate-base results/forward-macos27
set -eu

usage="usage: forward-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/forward
mkdir -p "$out"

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

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

status=0
# Left undone when a key is found, so the output stays in the guest.
cleaned=no
cleanup() {
	[ "$cleaned" = yes ] || g "sh $guest/forward.sh clean" > "$out/clean.txt" 2>&1 || true
}
trap cleanup EXIT

# install STEP [OPTION]: guard-daemon.sh install with the stand-in agent.
install() {
	if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh ${2:-}" > "$out/install-$1.txt" 2>&1; then
		cat "$out/install-$1.txt"
		echo "STOP: the install failed"
		exit 1
	fi
	grep -i -E 'forward' "$out/install-$1.txt" | sed 's/^/   /' || true
}

echo "3. A clean install of Guard, with a stand-in agent, without --forward-blocks"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
install clean

echo "4. A disposable account, its decoys, two odd names and the small program"
g "sh $guest/forward.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "5. Forwarding off: blocks reach no line"
g "sh $guest/forward.sh off 0" || status=1

echo "6. Upgrade with --forward-blocks"
install on --forward-blocks

echo "7. Forwarding on: the start line, and each block's line read back whole"
g "sh $guest/forward.sh on 1" || status=1

echo "8. A standard account and the log"
g "sh $guest/forward.sh standard" || status=1

echo "9. Another program's line under Guard's subsystem"
g "sh $guest/forward.sh impostor" || status=1

echo "10. 200 refused reads: the rate limit"
g "sh $guest/forward.sh rate" || status=1

echo "11. A restart of guardd"
g "sh $guest/forward.sh restart 2" || status=1

echo "12. Upgrade with neither option: forwarding kept on"
install kept
g "sh $guest/forward.sh kept 3" || status=1

echo "13. Upgrade with --no-forward-blocks: forwarding off again"
install no --no-forward-blocks
g "sh $guest/forward.sh off 3" || status=1

echo "14. Search the results and the lines for either real VM key before fetching them"
fetched="$base/results $base/collector.ndjson"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -c -F -f ~/.config/guard/agent-key $fetched || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -c -F -f ~/.config/guard/openai-key $fetched || true" | awk -F: '{s += $NF} END {print s + 0}')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ]; then
	cleaned=yes
	echo "STOP: a VM key is in the results or the lines; they stay in the guest, under $base."
	exit 1
fi
g "cat $base/results" > "$out/results.txt"
g "cat $base/collector.ndjson" > "$out/collector.ndjson"
shaped="$(grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out" | wc -l | tr -d ' ')"
echo "   files with anything key-shaped: $shaped"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi

echo "15. Delete the account, its files and the small program; Guard stays installed, forwarding off"
g "sh $guest/forward.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"

cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED|READ ' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Forwarding to the unified log in $vm: every check passed."
else
	echo "Forwarding to the unified log in $vm: not every check passed."
	status=1
fi
exit "$status"
