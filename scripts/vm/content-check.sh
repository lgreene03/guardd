#!/bin/sh
# Footholds from outside: content
# roots with a stand-in handler, its switch on for this check only. A
# handler is named only by its code identity, and never as a shell, an
# interpreter or a general tool, so the stand-ins are Apple's
# own programs that run what they are given, named by platform identity in
# the configuration for this check alone: the handler is caffeinate, which
# runs a program as its child; its own helper is nice, which runs one in
# its own place; and the child on its list is time, which runs one as its
# child. They run as one disposable account, footcontent, not an
# administrator, holding decoys only (scripts/vm/guest/footroots.sh):
#   - with content sessions told: the shell the handler starts reads a decoy
#     ~/.aws/credentials, let through and told under R-001 in a content
#     session; a .env it reads is told under R-022;
#   - the handler's helper is no root: what it runs is, its session started
#     by what it ran, run by nice;
#   - the child on its list is no root either, but keeps the handler's mark,
#     so what it runs is a root, run by time;
#   - the developer's own time, outside any handler, runs a read in no
#     session;
#   - told or not, the shell's launchd job is refused under R-017, and its
#     open of an application under R-018;
#   - the shell's start of the stand-in agent is told under R-012, and a bulk
#     deletion of 60 decoys counts with no project, told under R-014;
#   - with content sessions refused: the shell's read of the decoy is
#     refused; its start of the stand-in agent is refused under R-012 and the
#     agent never runs; its bulk deletion stops at the limit, 50 deleted and
#     10 kept; the developer's own shell reads the decoy and deletes 60 files,
#     untouched;
#   - with the switch off, the default: the handler's shell reads the decoy
#     in no session;
# then the account is deleted, Guard is uninstalled and nothing may be left.
#
# Benign by construction: decoys only, in a disposable account; the stand-in
# handler, its helper and its child are Apple's own programs, and the
# stand-in agent a copy of /bin/sh. Start the VM contained
# (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/content-check.sh VM OUT
set -eu

usage="usage: content-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
user=footcontent
t() { tart exec "$vm" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/footroots
fr="$base/footroots.sh"
home="/Users/$user"
decoy="$home/.aws/credentials"
handler=/usr/bin/caffeinate
helper=/usr/bin/nice
child=/usr/bin/time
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
cleanup() {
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
# as_handler SCRIPT: the stand-in handler, started as the account at the
# Mac, starts a shell, its child, that runs SCRIPT.
as_handler() { t sudo -u "$user" -H "$handler" -i /bin/sh -c "$1" 2>&1 || true; }
# through_handler PROGRAM ARG...: the stand-in handler, so started, runs
# PROGRAM itself as its child.
through_handler() { t sudo -u "$user" -H "$handler" -i "$@" 2>&1 || true; }
# as_developer SCRIPT: the account's own shell at the Mac.
as_developer() { t sudo -u "$user" -H /bin/sh -c "$1" 2>&1 || true; }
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
install() {
	t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
	# At level sessions, so that the exec that starts each session, which is
	# no decision, is in the log beside its decisions. The handlers only with
	# the switch on, since the installer refuses them otherwise.
	handlers=""
	[ "$1" = off ] || handlers="--handler stand-in=own:platform:com.apple.caffeinate --handler stand-in=own:platform:com.apple.nice --handler stand-in=child:platform:com.apple.time"
	# shellcheck disable=SC2086 # handlers holds whole options, none with a space.
	if ! t sh "$guest/guard-daemon.sh" install --test-root "$base/agent-sh" --log-level sessions --content-sessions "$1" $handlers \
		> "$out/install-$1.txt" 2>&1; then
		cat "$out/install-$1.txt"
		echo "STOP: the install with content sessions $1 failed"
		exit 1
	fi
	installed=yes
	grep -F '"footholds"' "$out/install-$1.txt" || echo "   (no footholds line: every switch off)"
	sleep 3
}
# The account's 60 decoys in ~/Documents/bulk, made afresh.
decoys() { t sudo -u "$user" -H /bin/sh -c 'mkdir -p ~/Documents/bulk && i=1 && while [ "$i" -le 60 ]; do echo decoy > ~/Documents/bulk/f$i; i=$((i + 1)); done'; }
kept() { t sudo -u "$user" -H /bin/sh -c 'ls ~/Documents/bulk 2> /dev/null | wc -l' | tr -d ' '; }

echo "3. A disposable account; the stand-ins' identities"
t sh "$guest/footroots.sh" setup "$user" || { echo "STOP: setup failed"; exit 1; }
for p in "$handler" "$helper" "$child"; do
	result "identity: $p $(t codesign -dv "$p" 2>&1 | grep -E '^Identifier=|^Platform identifier=' | tr '\n' ' ')"
done
t sudo -u "$user" -H /bin/sh -c 'mkdir -p ~/work && printf "DECOY_API_KEY=%s\n" "$1" > ~/work/.env' sh "$(token)"

echo "4. Install Guard with content sessions told, for this check only"
install told

echo "5. Told: the handler's shell, its helper, its child"
m="$(mark)"
saw told-shell-read "$(as_handler 'cat ~/.aws/credentials')" read
q told "$m" told-shell-record "$decoy" content
m="$(mark)"
saw told-shell-env "$(as_handler 'cat ~/work/.env')" read
q told "$m" told-shell-env-record "$home/work/.env" content
m="$(mark)"
saw told-helper-child "$(through_handler "$helper" -n 0 /bin/cat "$decoy")" read
q rootby "$m" told-helper-child-record "$decoy" content /bin/cat "$helper"
m="$(mark)"
saw told-known-child "$(through_handler "$child" /bin/cat "$decoy")" read
q rootby "$m" told-known-child-record "$decoy" content /bin/cat "$child"
m="$(mark)"
saw told-developer-time "$(as_developer "$child /bin/cat ~/.aws/credentials")" read
q untouched "$m" told-developer-time-record "$decoy"

echo "5b. Told: what would run outside every session is refused all the same"
# A refused exec ends the process that asked it, so each refusal is known
# by its record, and by the program never saying it was done.
m="$(mark)"
job_out="$(as_handler 'launchctl submit -l com.example.footcheck -- /usr/bin/true && echo submitted')"
case "$job_out" in
*submitted*) result "told-job: FAILED: the job was submitted"; status=1 ;;
*) result "told-job: not submitted" ;;
esac
q rule "$m" told-job-record R-017 content deny
m="$(mark)"
open_out="$(as_handler 'open -b com.apple.calculator && echo opened')"
case "$open_out" in
*opened*) result "told-open: FAILED: the application was asked"; status=1 ;;
*) result "told-open: not asked" ;;
esac
q rule "$m" told-open-record R-018 content deny

echo "6. Told: the shell starts the stand-in agent and deletes in bulk"
m="$(mark)"
agent_out="$(as_handler "$base/agent-sh -c 'echo started-agent'")"
case "$agent_out" in
*started-agent*) result "told-agent-start: the agent started, told" ;;
*) result "told-agent-start: FAILED: $(printf '%s\n' "$agent_out" | head -n 1)"; status=1 ;;
esac
q exec "$m" told-agent-record R-012 content allow
decoys
m="$(mark)"
as_handler 'rm ~/Documents/bulk/f*' > /dev/null
left="$(kept)"
if [ "$left" = 0 ]; then
	result "told-bulk: all 60 deleted, told"
else
	result "told-bulk: FAILED: $left kept"
	status=1
fi
q bulk "$m" told-bulk-record content allow

echo "7. Content sessions refused"
install refused
m="$(mark)"
saw refused-shell-read "$(as_handler 'cat ~/.aws/credentials')" refused
q refused "$m" refused-shell-record "$decoy" content
m="$(mark)"
agent_out="$(as_handler "$base/agent-sh -c 'echo started-agent'")"
case "$agent_out" in
*started-agent*) result "refused-agent-start: FAILED: the agent started"; status=1 ;;
*) result "refused-agent-start: the agent did not start" ;;
esac
q exec "$m" refused-agent-record R-012 content deny
decoys
m="$(mark)"
as_handler 'rm ~/Documents/bulk/f*' > /dev/null
left="$(kept)"
if [ "$left" = 10 ]; then
	result "refused-bulk: stopped at the limit (50 deleted, 10 kept)"
else
	result "refused-bulk: FAILED: ${left:-?} kept, not 10"
	status=1
fi
q bulk "$m" refused-bulk-record content deny
m="$(mark)"
saw refused-developer-read "$(as_developer 'cat ~/.aws/credentials')" read
decoys
as_developer 'rm ~/Documents/bulk/f*' > /dev/null
left="$(kept)"
if [ "$left" = 0 ]; then
	result "refused-developer-bulk: all 60 deleted"
else
	result "refused-developer-bulk: FAILED: $left kept"
	status=1
fi
q none "$m" refused-developer-records content

echo "8. The switch off, as installed by default"
install off
m="$(mark)"
saw off-shell-read "$(as_handler 'cat ~/.aws/credentials')" read
q none "$m" off-no-content-session content

echo "9. Clean up, then uninstall"
t cat "$base/results" > "$out/results.txt"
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
	echo "Content roots in $vm: every check passed."
else
	echo "Content roots in $vm: not every check passed."
	status=1
fi
exit "$status"
