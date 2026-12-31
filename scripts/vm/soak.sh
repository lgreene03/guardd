#!/bin/sh
# The soak: a long run of Guard enforcing through ordinary work
# (scripts/vm/guest/soak.sh says what runs each minute). Installs Guard, starts the loop detached in the guest, waits for
# it, sums it up, and uninstalls. Passes when guardd never restarted, every
# decoy read by the stand-in agent was refused and every one by the
# developer read, every self-test passed, the ordinary work never failed,
# and nothing else was refused.
#
# Benign. Start the VM contained. Run from the repository root; for a day,
# HOURS is 24. SOAK_MINUTES=N runs N minutes instead, for a smoke run.
# Usage: scripts/vm/soak.sh VM OUT HOURS
set -eu

usage="usage: soak.sh VM OUT HOURS"
vm="${1:?$usage}"
out="${2:?$usage}"
hours="${3:?$usage}"
minutes="${SOAK_MINUTES:-$((hours * 60))}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
agent_base=/Users/Shared/notices
base=/Users/Shared/soak
mkdir -p "$out"

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync, install, plant the decoy, and a small local package to build"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $base $agent_base; sudo mkdir -p $agent_base $base; sudo chown admin $agent_base $base; sudo chmod 755 $agent_base $base; sudo cp /bin/sh $agent_base/agent-sh; sudo chmod 755 $agent_base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh" > "$out/install.txt" 2>&1 || { cat "$out/install.txt"; exit 1; }
g "sh $guest/notices.sh plant" > /dev/null
g "mkdir -p $base/crate/src && printf '[package]\nname = \"soak\"\nversion = \"0.1.0\"\nedition = \"2021\"\n' > $base/crate/Cargo.toml && printf 'fn main() { println!(\"soak\"); }\n' > $base/crate/src/main.rs"

echo "2. The loop, for $minutes minute(s), detached in the guest"
g "perl -MPOSIX -e 'fork and exit; POSIX::setsid(); exec @ARGV or die' sh $guest/soak.sh run $minutes < /dev/null > /dev/null 2>&1"
started="$(date +%s)"
timed_out=0
until g "test -e $base/DONE" 2> /dev/null; do
	sleep 300
	if last="$(g "tail -n 1 $base/samples.txt" 2> /dev/null)"; then
		echo "   $last"
	else
		echo "   (the guest did not answer)"
	fi
	if [ $(($(date +%s) - started)) -gt $((minutes * 60 + 1800)) ]; then
		echo "STOP: the loop has not finished half an hour after it should have"
		timed_out=1
		break
	fi
done

echo "3. Sum up"
g "cat $base/samples.txt" > "$out/samples.txt" 2>&1 || true
g "cat $base/unwanted.jsonl 2>/dev/null" > "$out/unwanted.jsonl" || true
g "sh $guest/soak.sh summary" | tee "$out/summary.txt"

echo "4. Clean and uninstall"
g "sh $guest/notices.sh clean" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true

status=0
[ "$timed_out" -eq 0 ] || { echo "   the loop did not finish in time"; status=1; }
pids="$(sed -n 's/^minutes sampled: [0-9]*; guardd pids seen: //p' "$out/summary.txt" | wc -w | tr -d ' ')"
[ "$pids" -eq 1 ] || { echo "   guardd restarted: $pids pids"; status=1; }
grep -q "^ordinary work that failed: 0 of" "$out/summary.txt" || status=1
grep -q "cargo builds that failed: 0 of" "$out/summary.txt" || status=1
grep -q "^agent reads of the decoy not refused: 0; developer reads not read: 0" "$out/summary.txt" || status=1
grep -q "failed: 0$" "$out/summary.txt" || status=1
grep -q "^unwanted refusals: 0" "$out/summary.txt" || status=1
grep -q "^left: none" "$out/uninstall.txt" || status=1
if [ "$status" -eq 0 ]; then
	echo "Soak in $vm, $minutes minute(s): every check passed."
else
	echo "Soak in $vm, $minutes minute(s): not every check passed."
fi
exit "$status"
