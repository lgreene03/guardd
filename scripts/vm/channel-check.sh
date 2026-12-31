#!/bin/sh
# The control service: guardd answers the
# control protocol over XPC, as the launchd Mach service its plist names,
# local.guard.control and the active slot's letter, beside its socket. The
# channel a system extension will have, checked in a daemon now. From a
# clean install with a stand-in agent:
#   - the developer's guard status, by the service alone, answers from
#     guardd, outside any session;
#   - a stand-in agent session's, by the service alone, names its session,
#     which guardd finds from the peer's pid (XPC's public interface gives no
#     audit token), and the socket names the same one;
#   - guardd said at start that it serves the service, and its listener
#     reported no error;
#   - after kill -9, the service answers again, from the new guardd;
#   - uninstalled, the service is gone, and guard says Guard is not running,
#     naming the base service, since no slot is left to name.
#
# The install it checks is one of the slot layout: the service's name is read
# from the guest once the install is there.
#
# Benign by construction: guard status, run as the developer and as a copy
# of /bin/sh that guardd's root rule names. Start the VM contained all the
# same (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/channel-check.sh VM OUT
#   scripts/vm/channel-check.sh golden-gate-base results/channel-macos27
set -eu

usage="usage: channel-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/channel
guard=/usr/local/bin/guard
base_service=local.guard.control
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { g "/bin/sh -c '. $guest/slot.sh; $1'"; }
mkdir -p "$out"
: > "$out/results.txt"
status=0
say() { echo "   $*" | tee -a "$out/results.txt"; }
fail() { say "NOT: $*"; status=1; }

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

echo "2. Sync and install Guard, with a stand-in agent"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
cat "$out/install.txt"
service="$(guest_name guard_service)"
label="$(guest_name guard_label)"
say "the daemon runs as $label, the service is $service"
grep -q "the control service $service answers" "$out/install.txt" || fail "the installer did not find the service answering"

# caller FILE: "SESSION KIND PID" from a saved guard status --json.
caller() {
	/usr/bin/python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
c = d["caller"]
print(c.get("session") or "none", c.get("kind") or "none", d["pid"])' "$1"
}
# ask NAME WAY: guard status --json by WAY alone, as the developer; saved
# as OUT/NAME.json.
ask() {
	if g "GUARD_CHANNEL=$2 $guard status --json" > "$out/$1.json" 2> "$out/$1.err"; then
		caller "$out/$1.json"
	else
		echo "failed: $(head -n 1 "$out/$1.err")"
	fi
}
# fetch NAME: what the stand-in saved in the guest as NAME.json, copied to
# OUT/NAME.json, and its caller.
fetch() {
	if g "cat $base/$1.json" > "$out/$1.json" 2> /dev/null && [ -s "$out/$1.json" ]; then
		caller "$out/$1.json"
	else
		echo "failed: $(g "head -n 1 $base/$1.err" 2> /dev/null)"
	fi
}

echo "3. The developer, by the service alone"
pid="$(g "sudo launchctl print system/$label | awk '/^\tpid = / {print \$3; exit}'")" || pid=""
[ -n "$pid" ] || fail "launchd names no running guardd"
dev="$(ask dev-service service)"
say "dev by service: $dev (guardd is pid $pid)"
[ "$dev" = "none none $pid" ] || fail "the developer's status by the service is not guardd's, outside a session"

echo "4. One stand-in agent session, by the service and then by the socket"
# Both asks from inside one run of the stand-in, so both must name one
# session: each run of it is a session of its own.
g "$base/agent-sh -c 'GUARD_CHANNEL=service $guard status --json > $base/agent-service.json 2> $base/agent-service.err; GUARD_CHANNEL=socket $guard status --json > $base/agent-socket.json 2> $base/agent-socket.err'" || true
agent_service="$(fetch agent-service)"
agent_socket="$(fetch agent-socket)"
say "agent by service: $agent_service"
say "agent by socket:  $agent_socket"
case "$agent_service" in
"none "* | failed*) fail "the service did not find the agent session" ;;
*) [ "$agent_service" = "$agent_socket" ] || fail "the service and the socket name different callers" ;;
esac
case "$agent_service" in
*" claude_code $pid") ;;
*) fail "the agent session is not claude_code's in guardd $pid" ;;
esac

echo "5. guardd's own account of the service"
g "sudo cat /Library/Logs/Guard/guardd.err" > "$out/guardd-err.txt" 2>&1 || true
grep -F "guardd: control service $service" "$out/guardd-err.txt" | tail -n 3 | sed 's/^/   /'
grep -q -x "guardd: control service $service" "$out/guardd-err.txt" || fail "guardd never said it serves the service"
if grep -q -F "guardd: control service $service:" "$out/guardd-err.txt"; then
	fail "the listener reported an error"
fi

echo "6. kill -9, and the service answers from the new guardd"
if [ -z "$pid" ]; then
	fail "no guardd pid to kill, so the restart was not checked"
else
	g "sudo kill -9 $pid"
	start="$(date +%s)"
	again=""
	i=0
	while [ "$i" -lt 20 ]; do
		again="$(ask after-kill service)"
		case "$again" in
		"none none "*) [ "$again" != "none none $pid" ] && break ;;
		esac
		i=$((i + 1))
		sleep 1
	done
	say "after kill -9: $again, $(($(date +%s) - start)) s"
	case "$again" in
	"none none $pid" | failed* | "") fail "the service did not answer from a new guardd" ;;
	esac
fi

echo "7. Uninstall; the service is gone"
# A copy of guard to ask with, since the uninstall removes the installed one.
g "cp '/Library/Application Support/Guard/bin/guard' $base/guard-copy"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || fail "the uninstall failed"
gone="$(g "GUARD_CHANNEL=service $base/guard-copy status 2>&1; echo exit \$?" 2>&1 || true)"
echo "$gone" > "$out/after-uninstall.txt"
say "after uninstall: $(echo "$gone" | tr '\n' ' ')"
if echo "$gone" | grep -q "^exit 0$"; then
	fail "something still answers as the service"
elif ! echo "$gone" | grep -q "Guard is not running: $base_service is not answering"; then
	fail "guard did not say the base service is not answering"
fi

g "sudo rm -rf $base" || true
if [ "$status" -eq 0 ]; then
	echo "The control service in $vm: every check passed." | tee -a "$out/results.txt"
else
	echo "The control service in $vm: not every check passed." | tee -a "$out/results.txt"
fi
exit "$status"
