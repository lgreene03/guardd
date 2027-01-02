#!/bin/sh
# The report checks, in a VM from a clean install:
#   - guard exposure (A2) names the decoy credential files in e2's home and
#     the agents present, prints no secret, and opens no credential file to
#     do it (fs_usage traces every open it makes);
#   - guard coverage (D1) says Enforced, Paused and Off as the state changes,
#     and that Guard protects itself;
#   - the notifier says once, within a minute, that Guard stopped
#     protecting when guardd is stopped, and once that it is back.
# Then Guard is uninstalled and nothing is left.
#
# Benign: decoys only, no model, no agent. Start the VM contained all the
# same (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/report-check.sh VM OUT
set -eu

usage="usage: report-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/report
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

echo "1. Sync and install"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $base"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 1 "$out/install.txt"

status=0
expect_text() {
	if grep -q -F "$2" "$out/$1.txt"; then
		echo "   $1 says \"$2\""
		g "echo '$1: says \"$2\"' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: does not say \"$2\"' >> $base/results"
		status=1
	fi
}

echo "2. guard exposure, watched"
g "sh $guest/report.sh plant" || status=1
g "sh $guest/report.sh witness" || status=1
g "cat $base/exposure.txt" > "$out/exposure.txt" 2>&1 || true
g "cat $base/guard-opens.txt" > "$out/guard-opens.txt" 2>&1 || true

echo "3. guard coverage, enforcing, paused and stopped"
g "zsh -l -c 'guard coverage'" > "$out/coverage.txt" 2>&1 || status=1
expect_text coverage "Guard is running and enforcing. Self-protection is on (R-008)."
expect_text coverage "AWS credentials       Enforced (R-001)"
expect_text coverage "Guard itself          Enforced (R-008)"
expect_text coverage "Claude Code, by its signature (com.anthropic.claude-code, team Q6L2SF6YDW)"
g "zsh -l -c 'guard get'" > "$out/get.txt" 2>&1 || status=1
expect_text get "connections  told"
expect_text get "records      refused"
expect_text get "log-detail   decisions"
if grep -q "not known" "$out/get.txt"; then
	echo "   guard get does not know a setting"
	status=1
fi
g "zsh -l -c 'guard get records'" > "$out/get-records.txt" 2>&1 || status=1
expect_text get-records "To change it, install Guard again with --traces told or --traces off."
g "zsh -l -c 'guard pause 15m'" > /dev/null 2>&1 || status=1
g "zsh -l -c 'guard coverage'" > "$out/coverage-paused.txt" 2>&1 || status=1
expect_text coverage-paused "AWS credentials       Paused until"
g "zsh -l -c 'guard resume'" > /dev/null 2>&1 || status=1

echo "4. Fault notices"
g "sh $guest/report.sh faults" || status=1
g "cat $base/coverage-stopped.txt" > "$out/coverage-stopped.txt" 2>&1 || true
expect_text coverage-stopped "Guard is NOT running"
expect_text coverage-stopped "AWS credentials       Off: Guard is not running"
g "cat /Users/admin/Library/Logs/guard-notify.log" > "$out/notify.log" 2>&1 || true

echo "5. Clean and uninstall"
g "sh $guest/report.sh clean" || true
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

echo "6. Search the results for either real VM key before keeping them"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -c -F -f ~/.config/guard/agent-key $base/exposure.txt $base/results || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -c -F -f ~/.config/guard/openai-key $base/exposure.txt $base/results || true" | awk -F: '{s += $NF} END {print s + 0}')"
shaped="$(grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out" | wc -l | tr -d ' ')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, files with anything key-shaped: $shaped"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
if [ "$status" -eq 0 ] && ! grep -q -E "does NOT|did NOT|NOT told|OPENED|does not say|exited" "$out/results.txt"; then
	echo "The report checks in $vm: every check passed."
else
	echo "The report checks in $vm: not every check passed."
	status=1
fi
exit "$status"
