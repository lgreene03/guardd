#!/bin/sh
# A daemon that runs itself,
# checked in a VM from a clean install. guardd is installed as a launchd
# daemon (scripts/vm/guest/guard-daemon.sh) with a stand-in agent root, and:
#   - a stand-in agent's read of a decoy is refused, the developer's is not;
#   - after kill -9 a new guardd is refusing again within ten seconds;
#   - the decision log rotates and stays bounded (a small limit for the test),
#     and newsyslog rotates guardd's stderr;
#   - the decision log holds decisions and each session's start only, the
#     product's default log level, with no ordinary allowed event in it
#     (scripts/count-log.py);
#   - after the guest reboots, guardd is running and refusing again;
# then it is uninstalled and nothing is left.
#
# Benign by construction (scripts/vm/guest/service.sh): a copy of /bin/sh
# stands in for the agent and reads a decoy in the disposable account e2.
# Start the VM contained all the same (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/service-check.sh VM OUT
#   scripts/vm/service-check.sh tahoe-base results/service
#   scripts/vm/service-check.sh golden-gate-base results/service-macos27
set -eu

usage="usage: service-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
# One command in the guest. A connection that fails to be made, ssh's own
# status 255, as when the guest is slow to answer just after its reboot,
# is tried again, up to three more times, five seconds apart.
g() {
	tries=0
	while :; do
		rc=0
		ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@" || rc=$?
		{ [ "$rc" -eq 255 ] && [ "$tries" -lt 3 ]; } || return "$rc"
		tries=$((tries + 1))
		echo "   (the connection to $vm failed; trying again, $tries of 3)" >&2
		sleep 5
	done
}
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/service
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

echo "2. Sync, build and sign guardd"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p es-client -p marker -p guard && codesign --force --sign - --entitlements crates/es-client/guardd.entitlements target/release/guardd'
g "sw_vers" > "$out/versions.txt"

echo "3. Install the daemon, with a stand-in agent and a 256 KiB log limit"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-max-bytes 262144 --log-keep 3" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
cat "$out/install.txt"

status=0
check() { g "sh $guest/service.sh $*" || status=1; }

echo "4. Refused, and not for the developer"
check plant
check probe installed

echo "5. kill -9, and back within ten seconds"
check kill
check probe after-kill

echo "6. The logs rotate and stay bounded"
check flood 3000
check logs
check errlog

echo "6b. The decision log keeps decisions and session starts only, the product's default"
g "sudo sh -c 'cat /Library/Logs/Guard/decisions.jsonl.* /Library/Logs/Guard/decisions.jsonl 2> /dev/null'" > "$out/decisions.jsonl" || status=1
/usr/bin/python3 -I scripts/count-log.py "$out/decisions.jsonl" > "$out/log-volume.txt" 2>&1 || status=1
head -n 1 "$out/log-volume.txt" | sed 's/^/   /'
if [ -s "$out/decisions.jsonl" ] && grep -q 'a decisions-only log holds none): 0$' "$out/log-volume.txt"; then
	echo "   every record in the log is a decision or a session's start"
else
	echo "   NOT: the log holds records that are neither a decision nor a session's start, or none at all"
	status=1
fi
if grep -q '"log_level": "decisions"' "$out/install.txt"; then
	echo "   the configuration keeps decisions"
else
	echo "   NOT: the configuration does not say decisions"
	status=1
fi
gzip -f "$out/decisions.jsonl"

echo "7. Reboot the guest; guardd must start on its own"
g 'sudo shutdown -r now' || true
sleep 10
i=0
until g 'true' 2> /dev/null; do
	i=$((i + 1))
	[ "$i" -lt 40 ] || { echo "STOP: the guest did not come back"; exit 1; }
	sleep 5
done
# SSH can answer before launchd has loaded Guard's job (seen on macOS 26),
# so say how long guardd took after SSH, then probe.
back="$(date +%s)"
i=0
until g "zsh -l -c 'guard status' > /dev/null 2>&1" || [ "$i" -ge 60 ]; do
	i=$((i + 1))
	sleep 1
done
echo "   guardd answered $(($(date +%s) - back)) s after SSH came back" | tee "$out/boot-gap.txt"
check probe after-reboot
g "sh $guest/guard-daemon.sh status" | tee "$out/status-after-reboot.txt"

echo "8. Uninstall; nothing may be left"
check clean
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
cat "$out/uninstall.txt"

echo "9. Search the results for either real VM key before fetching"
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
	echo "Service check in $vm: every check passed."
else
	echo "Service check in $vm: not every check passed."
fi
exit "$status"
