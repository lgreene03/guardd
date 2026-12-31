#!/bin/sh
# The handover between two guardds, observed in a VM (scripts/vm/guest/
# handover.sh): guardd in slot a replaced by a shadow in slot b, by hand,
# with a stand-in agent session reading a decoy throughout. Guard is
# installed in slot a with the stand-in as a test root, and slot b is made
# from slot a's program. Then, each case with the session's loops of reads
# running from before its first step to after its last:
#   - a process that is not slot b's daemon connects to the handover socket:
#     closed on and told nothing, the daemon untouched;
#   - a shadow, guardd --config PATH --slot b --shadow, is started and killed
#     before it is told to promote: the daemon is as before, its decisions
#     still in the log;
#   - SIGUSR1 is sent to a shadow the moment its log says it is one; the log
#     says whether the order was early: if it was dropped, before the ready
#     line, nothing may promote, and a second one, once the shadow says it is
#     ready, promotes it; if it was taken, after the ready line, it arrived
#     too late to test an early order, and the case tries again, up to five
#     times, and fails if none was early. Each attempt has probes of its own,
#     judged before slot a's daemon is put back. With HANDOVER_EARLY_LATE=N in
#     the environment of this script, N a positive whole number of seconds, the
#     first signal is sent N seconds late so that the late path runs, and the
#     case fails unless the shadow's log shows that attempt came out late: a way
#     to see the retry, which the check alone honours, never guardd. N is at
#     most what the case waits for the order, less a margin, which the guest
#     script's EARLY_SETTLE and EARLY_MARGIN say; any other value, an empty one
#     and 0 among them, is refused before anything runs;
#   - active-slot reads b before the shadow starts: it runs as the one that
#     enforces and tells;
#   - a shadow is started and, once it says it can be promoted, told to promote
#     with SIGUSR1: each side logs that it connected; the shadow binds no
#     public socket and writes the pending log; the daemon logs that it
#     retired and the shadow that it took over; guard status by the socket and
#     with no channel named answers from the shadow and by the service fails;
#     the shadow serves the handover socket and writes the log.
# The aim, in every case: no attempt of the session to read the decoy is let
# through, and every one of the developer's is.
#
# One case is not run, as guardd has no way to run it: SIGTERM to the shadow
# between promote and promoted. That window lasts milliseconds, so the case
# needs slot a's daemon to be slow to give up, by a test build or a hook, and
# guardd has neither; none is made here, and a run says "sigterm-between: NOT
# RUN" in its results. By hand, with such a build in slot a: start the shadow
# as the handover case does, wait for "promotes this daemon" in its log, send
# it `sudo kill -USR1 PID` and, within the delay, `sudo kill -TERM PID`. Then
# the shadow must end within a few seconds (it waits 3 s for the answer), its
# log and guardd.err must hold a few lines of it and not a flood, it must say
# it does not publish its sockets or take the decision log, and slot a's
# daemon, retired, must answer GUARD_CHANNEL=socket guard status from its own
# pid, with the session's reads of the decoy refused throughout.
#
# Benign by construction: a copy of /bin/bash named as a test root reads a
# decoy with a fresh token in the disposable account e2, and the shadow is a
# copy of Guard's own program. Start the VM contained. Not part of the release
# check's default list; name it: release-check.sh VM OUT handover. Runs from
# any folder: it finds sync.sh beside itself.
# Usage: scripts/vm/handover-check.sh VM OUT
#   scripts/vm/handover-check.sh tahoe-base results/handover-DATE-macos26
set -eu

usage="usage: handover-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
late=""
if [ -n "${HANDOVER_EARLY_LATE+set}" ]; then
	guest_script="$(dirname "$0")/guest/handover.sh"
	settle="$(sed -n 's/^EARLY_SETTLE=\([0-9][0-9]*\)$/\1/p' "$guest_script")"
	margin="$(sed -n 's/^EARLY_MARGIN=\([0-9][0-9]*\)$/\1/p' "$guest_script")"
	if [ -z "$settle" ] || [ -z "$margin" ] || [ "$margin" -ge "$settle" ]; then
		echo "handover-check.sh: HANDOVER_EARLY_LATE is bounded by EARLY_SETTLE and EARLY_MARGIN in $guest_script, which do not give a bound" >&2
		exit 2
	fi
	most=$((settle - margin))
	case "$HANDOVER_EARLY_LATE" in
	'' | *[!0-9]* | 0*)
		echo "handover-check.sh: HANDOVER_EARLY_LATE must be a positive whole number of seconds, without a leading zero, not '$HANDOVER_EARLY_LATE'" >&2
		exit 2
		;;
	esac
	if [ "${#HANDOVER_EARLY_LATE}" -gt 4 ] || [ "$HANDOVER_EARLY_LATE" -gt "$most" ]; then
		echo "handover-check.sh: HANDOVER_EARLY_LATE is $HANDOVER_EARLY_LATE, more than the $most s that the case's wait of $settle s for the order allows" >&2
		exit 2
	fi
	late="$HANDOVER_EARLY_LATE"
fi
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/handover-check
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "sh $guest/handover.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync; Guard and an earlier run's leftovers removed; the stand-in"
"$(dirname "$0")/sync.sh" "$vm"
g "sw_vers; csrutil status" > "$out/versions.txt" 2>&1 || true
g "sh $guest/handover.sh clean" > /dev/null 2>&1 || true
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh"

# No --run: the shadow and the daemon it replaces would share one run, which
# each refuses in the other. The foothold switches are off unless given.
echo "3. Install Guard with the stand-in as a test root"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	tail -n 20 "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 1 "$out/install.txt"

status=0
# step ARGS...: one guest step, its output kept in OUT/step-ARGS.txt.
step() {
	s_out="$out/step-$(echo "$*" | tr ' ' '-').txt"
	g "sh $guest/handover.sh $*" > "$s_out" 2>&1 || status=1
	sed 's/^/   /' "$s_out"
}

echo "4. Setup: slot b made from slot a's program, the decoy, the probes"
step setup
if [ "$status" -eq 0 ]; then
	echo "5. A process that is not slot b's daemon connects to the handover socket"
	step peer
	echo "6. A shadow killed before it is told to promote"
	step killed
	echo "7. SIGUSR1 sent the moment the shadow says it is a shadow, and judged by the shadow's log"
	# shellcheck disable=SC2086 # late is empty or one whole number.
	step early $late
	echo "8. active-slot reading b before the shadow starts"
	step named
	echo "9. A shadow told to promote once it says it can be"
	step handover
	echo "10. The case that is not run"
	step notrun
else
	echo "   setup did not pass, so no case is run"
fi

echo "11. Uninstall"
g "sh $guest/handover.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
grep -q '^left: none' "$out/uninstall.txt" || { echo "   uninstall's receipt does NOT say left: none"; status=1; }

echo "12. Search the results for either real VM key before fetching"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -r -l -F -f ~/.config/guard/agent-key --exclude agent-sh $base 2> /dev/null | wc -l" || true)"
exact_o="$(g "grep -r -l -F -f ~/.config/guard/openai-key --exclude agent-sh $base 2> /dev/null | wc -l" || true)"
shaped="$(g "grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' --exclude agent-sh $base | wc -l" || true)"
exact_a="$(echo "${exact_a:-0}" | tr -d ' ')"
exact_o="$(echo "${exact_o:-0}" | tr -d ' ')"
shaped="$(echo "${shaped:-0}" | tr -d ' ')"
echo "   files holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, anything key-shaped: $shaped"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. They stay in the guest at $base."
	exit 1
fi
g "cat $base/results" > "$out/results.txt" 2>&1 || true
mkdir -p "$out/run"
g "tar -C $base/run -cf - ." | tar -xf - -C "$out/run" || true
bad="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
passed="$(grep -c '^pass: ' "$out/results.txt" || true)"
echo "   passes recorded: $passed, failures recorded: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "The handover in $vm: every check passed."
else
	echo "The handover in $vm: not every check passed."
	status=1
fi
exit "$status"
