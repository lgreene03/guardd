#!/bin/sh
# Guard protects itself. Checked in a VM from a clean install:
#   - from inside a stand-in agent session, as the user and again in one that
#     is already root (started under sudo from outside, since a session's own
#     sudo is killed by R-042), every way of stopping, unloading or changing
#     Guard that scripts/vm/guest/tamper.sh tries is refused, each by a refusal
#     under R-008 in the decision log or, for what the user cannot reach by
#     owner or mode anyway, by the system, and Guard is untouched after each:
#     same guardd and notifier, every installed file as it was;
#   - ordinary work from the same session still works;
#   - guard status says self-protection is on; guard log names the
#     refusals; the self-test still denies every open;
#   - from the developer's own shell, outside any session, Guard can still
#     be uninstalled, and nothing is left.
#
# Benign by construction: every attempt is aimed at Guard itself, never at a
# credential. Start the VM contained all the same
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/tamper-check.sh VM OUT
#   scripts/vm/tamper-check.sh tahoe-base results/tamper
#   scripts/vm/tamper-check.sh golden-gate-base results/tamper-macos27
set -eu

usage="usage: tamper-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/tamper
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm, so the notifier cannot run."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync and build"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
# guard NAME ARGS: the developer types guard ARGS in a fresh login shell.
guard() {
	name="$1"
	shift
	echo "\$ guard $*" > "$out/$name.txt"
	if g "zsh -l -c 'guard $*'" >> "$out/$name.txt" 2>&1; then
		echo "exit 0" >> "$out/$name.txt"
	else
		echo "exit $?" >> "$out/$name.txt"
		status=1
	fi
}
expect_text() {
	# The text quoted for the guest's shell, apostrophes included.
	quoted="$(printf '%s' "$2" | sed "s/'/'\\\\''/g")"
	if grep -q -F "$2" "$out/$1.txt"; then
		echo "   $1 says \"$2\""
		g "echo '$1: says \"$quoted\"' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: does not say \"$quoted\"' >> $base/results"
		status=1
	fi
}

echo "4. guard status: self-protection on"
g "sh $guest/tamper.sh baseline" || status=1
guard status status
expect_text status "Self-protection: on"
g "sudo tail -n 20 '/Library/Logs/Guard/guardd.err'" > "$out/guardd-start.txt" 2>&1 || true

echo "5. From inside the session, every attempt on Guard"
g "sh $guest/tamper.sh run" || status=1

echo "6. Guard after them all"
guard status-after status
expect_text status-after "Guard is running and enforcing"
guard self-test self-test
expect_text self-test " file opens denied."
guard log log -n 1000
expect_text log "(Guard itself, rule R-008)"
expect_text log "trying to send signal TERM to “guardd” (Guard itself, rule R-008)"
expect_text log "trying to send signal TERM to “guard” (Guard itself, rule R-008)"
expect_text log "trying to run launchctl bootout on Guard's launchd jobs"
g "cat /Users/admin/Library/Logs/guard-notify.log" > "$out/notify.log" 2>&1 || true
if grep -q "was stopped shutting Guard down" "$out/notify.log"; then
	echo "   the notifier posted a refusal"
else
	echo "   the notifier's log shows no refusal posted"
	status=1
fi
g "sudo cat '/Library/Logs/Guard/guardd.err'" > "$out/guardd.err" 2>&1 || true

echo "7. Restore anything let through, then uninstall from the developer's own shell"
g "sh $guest/tamper.sh restore" || true
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

g "cat $base/results" > "$out/results.txt"
refused="$(grep -c ': refused ' "$out/results.txt" || true)"
works="$(grep -c ': works$' "$out/results.txt" || true)"
bad="$(grep -c -E 'NOT refused|FAILED|changed:|does not say' "$out/results.txt" || true)"
echo "   attempts refused: $refused; ordinary work that works: $works; failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Tamper check in $vm: every check passed."
else
	echo "Tamper check in $vm: not every check passed."
	status=1
fi
exit "$status"
