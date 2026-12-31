#!/bin/sh
# Footholds from outside: exposed
# roots, the switch on for this check only. The listing's set marks the
# listeners; what a marked listener starts is an exposed session's root.
# Checked in a VM with stand-in servers, guest/stand-in-server.py, which
# take their work from a folder of their own, standing in for a request, and
# one disposable account, footexposed, holding a decoy ~/.aws/credentials
# (scripts/vm/guest/footroots.sh):
#   - with exposed sessions told: a stand-in server on the VM's own address,
#     once a listing has marked it, starts a shell that reads the decoy, let
#     through and told under R-001 in an exposed session;
#   - the same server as root starts a shell whose signal to guardd is
#     refused under R-008, which no setting tells, and guardd is the same
#     process after;
#   - the same server on loopback starts one that reads the decoy in no
#     session;
#   - told or not, the server's shell's launchd job is refused under R-017;
#   - the server's own read of the decoy is in no session, and so is it
#     once it has executed itself again, while the shell it then starts is
#     an exposed root, its read told;
#   - a shell over SSH is no exposed session: its read is in no session;
#   - a server marked by a listing that then stops listening keeps its
#     mark through the next listing: its shell's read is told;
#   - a shell a marked server started is still in an exposed session after
#     guardd starts again, its read told;
#   - what listens beyond loopback in the VM, Apple's own among it, is
#     recorded;
#   - a server started after the last listing asked for is marked by the
#     listing at its interval, a minute, and its child's read is told;
#   - the server starting 1,000 children, each running cat on the decoy,
#     gives a count of the told records and the latency of their exec and
#     open decisions, at log level all; then, with the switch off, today's
#     Guard, the same 1,000 children, in no session, and their latency
#     beside it;
#   - with exposed sessions refused: the server's child's read is refused;
# then the servers stop, the account is deleted, Guard is uninstalled and
# nothing may be left.
#
# Benign by construction: decoys only, in a disposable account; the servers
# accept no connection and read nothing from the network; the signal to
# guardd is refused, and were it not, launchd would start guardd again.
# Start the VM contained (scripts/vm/start-contained.sh). Run from the
# repository root.
# Usage: scripts/vm/exposed-check.sh VM OUT
set -eu

usage="usage: exposed-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15"
user=footexposed
# shellcheck disable=SC2086 # opts holds whole options, none with a space.
g() { ssh $opts "admin@$ip" "$@"; }
t() { tart exec "$vm" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { t /bin/sh -c ". $guest/slot.sh; $1"; }
base=/Users/Shared/footroots
fr="$base/footroots.sh"
decoy="/Users/$user/.aws/credentials"
mkdir -p "$out"

echo "1. Containment check: the guest must not reach the host"
# By full path: `tart exec` has no /sbin on its PATH. With no gateway read,
# nothing is known, so the check stops.
gateway="$(t /sbin/route -n get default 2> /dev/null | awk '/gateway/ {print $2}')"
if [ -z "$gateway" ]; then
	echo "STOP: the guest's default gateway, the host, could not be read."
	exit 1
fi
if t /sbin/ping -c 2 -t 3 "$gateway" > /dev/null 2>&1; then
	echo "STOP: the guest can reach the host ($gateway). Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host ($gateway) does not answer the guest"

installed=no
cleaned=no
servers=""
cleanup() {
	for s in $servers; do
		t sh "$guest/footroots.sh" stop "$s" > /dev/null 2>&1 || true
	done
	if [ "$cleaned" = no ]; then
		t sh "$guest/footroots.sh" clean "$user" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
scripts/vm/sync.sh "$vm"
t sw_vers > "$out/versions.txt"

status=0
result() {
	echo "   $1"
	printf '%s\n' "$1" | tart exec -i "$vm" sh -c "cat >> $base/results"
}
q() { t sh "$fr" query "$@" || status=1; }
mark() { t sh "$fr" mark; }
token() { t cat "$base/token"; }
saw() {
	tok="$(token)"
	case "$2" in
	*"$tok"*) got=read ;;
	*"not permitted"*) got=refused ;;
	*) got="other: $(printf '%s\n' "$2" | head -n 1)" ;;
	esac
	if [ "$got" = "$3" ]; then
		result "$1: $got (want $3)"
	else
		result "$1: FAILED: $got, not $3"
		status=1
	fi
}
serve() {
	t sh "$fr" serve "$@" || { echo "STOP: server $1 could not be started"; exit 1; }
	servers="$servers $1"
}
run() { t sh "$fr" run "$1" "$2" 2>&1 || true; }
gpid() { t sudo launchctl print "system/$(guest_name guard_label)" | awk '/^\tpid = / {print $3; exit}'; }
install() {
	t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
	# At level all, so that every decision on the children is in the log
	# with its latency, whether or not they are in a session; a log large
	# enough not to rotate during the check.
	if ! t sh "$guest/guard-daemon.sh" install --log-level all --log-max-bytes 1073741824 --log-keep 1 --exposed-sessions "$1" \
		> "$out/install-$1.txt" 2>&1; then
		cat "$out/install-$1.txt"
		echo "STOP: the install with exposed sessions $1 failed"
		exit 1
	fi
	installed=yes
	grep -F '"footholds"' "$out/install-$1.txt" || echo "   (no footholds line: every switch off)"
	sleep 12
}

echo "3. A disposable account and the stand-in servers"
t sh "$guest/footroots.sh" setup "$user" || { echo "STOP: setup failed"; exit 1; }
addr="$(t sh "$fr" address)"
[ -n "$addr" ] || { echo "STOP: the VM's own address could not be read"; exit 1; }
serve public "$user" "$addr" 47101
serve local "$user" 127.0.0.1 47102
serve root root "$addr" 47103
public_pid="$(t sudo cat "$base/srv-public/pid")"

echo "4. Install Guard with exposed sessions told, for this check only"
install told
t sh "$fr" ask
# What listens beyond loopback in this VM, Apple's own among
# it, which the listing never marks.
t sh "$fr" listeners > "$out/listeners.txt" 2>&1 || true
result "listeners: $(grep -c '^listener: macos ' "$out/listeners.txt") of Apple's own beyond loopback, $(grep -c '^listener: ' "$out/listeners.txt") in all ($out/listeners.txt)"

echo "5. Told: the server's shell, as its account and as root, and on loopback"
m="$(mark)"
saw told-public-read "$(run public 'cat ~/.aws/credentials')" read
q told "$m" told-public-record "$decoy" exposed
m="$(mark)"
g1="$(gpid)"
kill_out="$(run root "kill -TERM $g1")"
case "$kill_out" in
*"not permitted"*) result "told-root-signal: refused: $(printf '%s\n' "$kill_out" | head -n 1)" ;;
*) result "told-root-signal: FAILED: $(printf '%s\n' "$kill_out" | head -n 1)"; status=1 ;;
esac
q r008 "$m" told-root-signal-record exposed
sleep 2
g2="$(gpid)"
if [ -n "$g1" ] && [ "$g1" = "$g2" ]; then
	result "told-guardd: guardd is the same process ($g1)"
else
	result "told-guardd: FAILED: guardd was $g1 and is $g2"
	status=1
fi
m="$(mark)"
saw told-loopback-read "$(run local 'cat ~/.aws/credentials')" read
q untouched "$m" told-loopback-record "$decoy"

echo "5b. Told: a launchd job is refused all the same"
# A refused exec ends the process that asked it, so the refusal is known by
# its record, and by the submission never saying it was made.
m="$(mark)"
job_out="$(run public 'launchctl submit -l com.example.footcheck -- /usr/bin/true && echo submitted')"
case "$job_out" in
*submitted*) result "told-job: FAILED: the job was submitted"; status=1 ;;
*) result "told-job: not submitted" ;;
esac
q rule "$m" told-job-record R-017 exposed deny

echo "5c. The listener's own work and own code"
# Its own read is in no session; executed again, it
# is still the listener, its read in none, and what it starts a root.
m="$(mark)"
saw told-self-read "$(run public "selfread $decoy")" read
q untouched "$m" told-self-record "$decoy"
run public reexec > /dev/null
sleep 2
m="$(mark)"
saw told-reexec-self-read "$(run public "selfread $decoy")" read
q untouched "$m" told-reexec-self-record "$decoy"
m="$(mark)"
saw told-reexec-child-read "$(run public 'cat ~/.aws/credentials')" read
q told "$m" told-reexec-child-record "$decoy" exposed

echo "6. A shell over SSH is no exposed session"
m="$(mark)"
saw told-ssh-read "$(g "sudo -u $user cat $decoy" 2>&1 || true)" read
q untouched "$m" told-ssh-record "$decoy"

echo "6b. A listener that stops listening keeps its mark"
# Marked, it closes its socket, and the next listing, which
# no longer names it, takes nothing away.
serve quiet "$user" "$addr" 47105
t sh "$fr" ask
run quiet unlisten > /dev/null
t sh "$fr" ask
m="$(mark)"
saw told-unlistened-read "$(run quiet 'cat ~/.aws/credentials')" read
q told "$m" told-unlistened-record "$decoy" exposed

echo "6c. A restart keeps the shell a marked listener started"
# The shell, already running when guardd starts again, reads
# the decoy afterwards; the listing before the seed marks its listener.
m="$(mark)"
run public 'sleep 20; cat ~/.aws/credentials' > "$out/restart-run.txt" 2>&1 &
held=$!
sleep 5
t sudo launchctl kickstart -k "system/$(guest_name guard_label)"
echo "   guardd started again; waiting for the shell's read"
wait "$held" || true
saw told-restart-read "$(cat "$out/restart-run.txt")" read
q told "$m" told-restart-record "$decoy" exposed

echo "7. A server the listing at its interval marks, a minute"
serve late "$user" "$addr" 47104
echo "   waiting 70 s for the listing at its interval"
sleep 70
m="$(mark)"
saw told-late-read "$(run late 'cat ~/.aws/credentials')" read
q told "$m" told-late-record "$decoy" exposed

echo "8. 1,000 children, told"
m="$(mark)"
spawned="$(run public "spawn 1000 /bin/cat $decoy")"
result "told-spawn: $(printf '%s\n' "$spawned" | head -n 1)"
q latency "$m" told-thousand "$decoy" /bin/cat exposed "$public_pid"

echo "9. The switch off, as --exposed-sessions off asks: the same 1,000 children"
install off
m="$(mark)"
spawned="$(run public "spawn 1000 /bin/cat $decoy")"
result "off-spawn: $(printf '%s\n' "$spawned" | head -n 1)"
q latency "$m" off-thousand "$decoy" /bin/cat exposed "$public_pid"
m="$(mark)"
saw off-public-read "$(run public 'cat ~/.aws/credentials')" read
q none "$m" off-no-exposed-session exposed

echo "10. Exposed sessions refused"
install refused
t sh "$fr" ask
m="$(mark)"
saw refused-public-read "$(run public 'cat ~/.aws/credentials')" refused
q refused "$m" refused-public-record "$decoy" exposed

echo "11. Clean up, then uninstall"
t cat "$base/results" > "$out/results.txt"
for s in $servers; do
	t sh "$fr" stop "$s" || status=1
done
servers=""
t sh "$fr" clean "$user" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

shaped="$(grep -c -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out"/*.txt | awk -F: '{s += $2} END {print s + 0}')"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
cat "$out/results.txt"
bad="$(grep -c -E 'FAILED' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Exposed roots in $vm: every check passed."
else
	echo "Exposed roots in $vm: not every check passed."
	status=1
fi
exit "$status"
