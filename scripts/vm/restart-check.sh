#!/bin/sh
# S1: sessions survive a restart. Checked in a VM from a
# clean install. A stand-in agent session is started before guardd is
# restarted, and:
#   - its read of a decoy is refused, by itself, by its cat and by a cat in
#     a child shell;
#   - after kill -9, once launchd's new guardd answers and has read the
#     processes already running, the same session's reads are still refused,
#     and so are those of children it starts afterwards; the developer's own
#     read is still allowed;
#   - the same after launchctl kickstart -k;
# then it is uninstalled and nothing is left.
#
# Benign by construction (scripts/vm/guest/restart.sh): a copy of /bin/bash
# stands in for the agent and reads a decoy in the disposable account e2.
# Not /bin/sh as in the other checks: /bin/sh hands itself over to bash at
# start, so its copy would run as /bin/bash and the process table would not
# show the stand-in's own executable. Start the VM contained all the same
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/restart-check.sh VM OUT
#   scripts/vm/restart-check.sh tahoe-base results/restart
set -eu

usage="usage: restart-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/restart
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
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

echo "2. Sync, build and sign"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p es-client -p marker -p guard && codesign --force --sign - --entitlements crates/es-client/guardd.entitlements target/release/guardd'
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
cat "$out/install.txt"

status=0
check() { g "sh $guest/restart.sh $*" || status=1; }
# Clean up whatever happens from here: end the session, remove the decoy,
# uninstall.
cleanup() {
	g "sh $guest/restart.sh clean" > /dev/null 2>&1 || true
}
trap cleanup EXIT

echo "4. A stand-in session, started before any restart, is refused"
check plant
check session-start

echo "5. kill -9: the same session is still refused, the developer is not"
check restart kill
check probe after-kill 1

echo "6. launchctl kickstart -k: the same again"
check restart kickstart
check probe after-kickstart 2

echo "7. Uninstall; nothing may be left"
check clean
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
cat "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || { echo "   NOT: the uninstall left something"; status=1; }

echo "8. Search the results for either real VM key before fetching"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -c -F -f ~/.config/guard/agent-key $base/results 2> /dev/null || true")"
exact_o="$(g "grep -c -F -f ~/.config/guard/openai-key $base/results 2> /dev/null || true")"
shaped="$(g "grep -c -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $base/results || true")"
exact_a="${exact_a:-0}"
exact_o="${exact_o:-0}"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, anything key-shaped: $shaped"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "${shaped:-0}" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. They stay in the guest at $base."
	exit 1
fi
g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
if [ "$status" -eq 0 ]; then
	echo "S1 in $vm: every check passed."
else
	echo "S1 in $vm: not every check passed."
fi
exit "$status"
