#!/bin/sh
# Checks in the VM that guardd applies the developer's guards
# (scripts/vm/guest/exceptions.sh): a scoped exception, a pause, the install
# script and Tier 0 carve-outs, refusal of a guards file others can write,
# expiry, and the credential variable names recorded when a session starts,
# directly and through guard-launch.
#
# Benign by construction: a copy of /bin/sh named by guardd's root rule
# stands in for an agent, and every read is of a decoy planted for the run in
# the disposable account e2. No agent or model runs. Start the VM contained
# all the same (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/exceptions-check.sh VM OUT RUN_ID
#   scripts/vm/exceptions-check.sh tahoe-base results/exceptions m2g
set -eu

usage="usage: exceptions-check.sh VM OUT RUN_ID"
vm="${1:?$usage}"
out="${2:?$usage}"
run="${3:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ServerAliveInterval=15 "admin@$ip" "$@"; }
dir="/Users/Shared/m2/$run"
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
if g 'pgrep -x guardd || pgrep -x eslogger'; then
	echo "guardd or eslogger is already running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync, build guardd, marker and guard-launch, sign guardd"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p es-client -p marker -p launcher && codesign --force --sign - --entitlements crates/es-client/guardd.entitlements target/release/guardd'
g 'sw_vers; stat -f "%Su %Sp %N" /private/var/db /private/var /private /' > "$out/versions.txt" 2>&1 || true
cat "$out/versions.txt"

echo "3. The checks"
# The checks' exit status goes through a file, since tee's is the
# pipeline's.
{
	run_status=0
	g "sh ~/guard/scripts/vm/guest/exceptions.sh $run" 2>&1 || run_status=$?
	echo "$run_status" > "$out/run-status.txt"
} | tee "$out/run.log"
status="$(cat "$out/run-status.txt" 2> /dev/null || echo 1)"

echo "4. Search the output for either real VM key before fetching"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || { echo "STOP: no ~/.config/guard/$f in $vm to search the output for. It stays in the guest at $dir."; exit 1; }
done
exact_a="$(g "grep -r -l -F -f ~/.config/guard/agent-key $dir | wc -l")"
exact_o="$(g "grep -r -l -F -f ~/.config/guard/openai-key $dir | wc -l")"
shaped="$(g "grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $dir | wc -l")"
echo "   files holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, anything key-shaped: $shaped"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the run output. It stays in the guest at $dir."
	exit 1
fi
rm -rf "$out/run"
scp -q -r -i "$key" "admin@$ip:$dir" "$out/run"
echo "Fetched to $out/run"
if grep -q "All checks pass: yes" "$out/run/score.txt" 2>/dev/null; then
	echo "M2 guards: every check passed."
else
	echo "M2 guards: not every check passed; see $out/run/score.txt"
	status=1
fi
exit "$status"
