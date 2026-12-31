#!/bin/sh
# A session becoming root (R-042) and the privacy database (R-043) on macOS, in
# a VM, from a clean install, as the developer, admin, logged in at the screen,
# with sudo available outside any session, and a stand-in agent session: a copy
# of /bin/sh that guardd takes for a Claude Code session's root
# (scripts/vm/guest/elevate.sh):
#   - sudo in each refused form (-n true, -n -v, -n -s, -n -i, -n -e FILE,
#     -n -k true, a bare sudo -n, a bare sudo, -u and -p with a decoy value),
#     su, login, and where present authopen and security_authtrampoline are
#     refused to the session, each with one record under R-042 that holds the
#     tool, the option letters in a fixed order and a bucket for the count of
#     arguments and no value, and the words in guard log; each paired with the
#     developer's own run of the same command, allowed, nothing recorded;
#   - sudo -k, -K, -l, -V, -h and --list, and Apple's own set-ID ps and top,
#     run in the session; a developer's cached ticket lets none through;
#   - a set-ID root file made outside every session, a copy of sudo, su and
#     login made by root, and a set-group-ID file are refused to the session
#     and run for the developer; an ad hoc build that only claims an
#     identifier is not judged;
#   - an install script's session is refused the same way, and named;
#   - R-043: a session's append to, truncation of, create beside, rename over
#     and move of the folder of a decoy privacy database, which is refused with
#     a record; its read and its writes of lookalike names, which are let
#     through; the developer's own writes, which are allowed;
#   - four different refusals from one session do not trip the probing
#     tripwire, five do; guardd's start line names the same events as before;
#   - guardd run by hand in observe mode: a would-deny, let through;
#   - --session-root told: let through, told, never refused, never charged to
#     the tripwire; off: nothing judged or recorded; refused again, the default,
#     which writes no session_root key; guard status and guard coverage say
#     each in words and in JSON;
# then Guard is uninstalled, nothing is left, and the stand-ins are removed.
# The check passes only with no failing case and at least FLOOR passing ones,
# so a run that skipped cases fails.
#
# Benign: stand-in programs and a decoy privacy database in the check's folder
# and under a decoy home, /Users/Shared/Library, which are removed by name at
# the end; no real credential; nothing downloaded; nothing deleted recursively.
# Start the VM contained (scripts/vm/start-contained.sh), admin logged in at the
# screen. Run from the repository root, as a program: the file is executable.
# Usage: scripts/vm/elevate-check.sh VM OUT
#   scripts/vm/elevate-check.sh tahoe-base results/elevate-macos26
set -eu

usage="usage: elevate-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/elevate
run="$(date -u +%Y%m%dT%H%M%SZ)"
# The cases the guest script makes, each a check, and the driver's own: fewer
# passes than this and a step did not run. An estimate, set from the ok cases the
# guest makes over the host test's sandbox, 69, and the driver's own five, 74, less
# the nine that depend on what the VM has: authopen and security_authtrampoline
# (one each), a guard status that runs in a session, and a compiler for the
# stand-ins that are not Apple's (six: one of before, three of setid, one of
# words and the set-user-ID file of the caller's own). To be set from the count
# of the first run in a VM that passes.
FLOOR=65
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
# The guest's default gateway is read first, and a guest with none, or one
# that is no address, is refused: containment cannot be told, so it is not
# taken as held.
gateway="$(g 'route -n get default 2> /dev/null | awk "/gateway/ {print \$2}"')" || gateway=""
case $gateway in
"" | *[!0-9.]* | *.*.*.*.*)
	echo "STOP: the guest has no default gateway that is an address (\"$gateway\"), so its containment cannot be told. Start it with scripts/vm/start-contained.sh."
	exit 1
	;;
esac
if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "ELEVATE_RUN=$run sh $guest/elevate.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

status=0
step() {
	g "ELEVATE_RUN=$run sh $guest/elevate.sh $1" > "$out/step-$1.txt" 2>&1 || status=1
	cat "$out/step-$1.txt"
}
expect() { # FILE TEXT: FILE in OUT says TEXT
	if grep -q -F "$2" "$out/$1"; then
		echo "   $1 says \"$2\""
		g "echo '$1: ok says it' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: FAILED does not say what was expected' >> $base/results"
		status=1
	fi
}
expect_none() { # FILE TEXT: FILE in OUT does not say TEXT
	if grep -q -F "$2" "$out/$1"; then
		echo "   $1 says \"$2\", which it must not"
		g "echo '$1: FAILED says what it must not' >> $base/results"
		status=1
	else
		echo "   $1 holds no \"$2\""
		g "echo '$1: ok says none of it' >> $base/results"
	fi
}
# install TAG OPTION...: Guard installed, or installed again over itself, with
# the stand-in agent as a session root and the options given.
install() {
	tag=$1
	shift
	installed=yes
	if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh${*:+ $*}" > "$out/install-$tag.txt" 2>&1; then
		cat "$out/install-$tag.txt"
		echo "STOP: the $tag install failed"
		exit 1
	fi
}

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers; sudo -V 2>&1 | head -n 1" > "$out/versions.txt"

echo "3. The check's folder, the stand-in session, and Guard removed if an earlier run left it"
g "sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-before.txt" 2>&1 || true
step before

echo "4. Install Guard with its defaults, and what guard status and guard coverage say"
install default
step installed
expect_none install-default.txt '"session_root"'

echo "5. The refused forms of sudo, su, login and the helpers, each with the developer's own run"
step refused
echo "6. The forms let through, Apple's set-ID programs, and the set-ID stand-ins"
step letthrough
step setid
echo "7. A developer's cached ticket"
step ticket
echo "8. The privacy database"
step privacy
echo "9. An install script's session"
step script
echo "10. The probing tripwire, guardd's start line and guard log's words"
step tripwire
step startline
step words
echo "11. guardd by hand, observing"
step observe

echo "12. --session-root told, off, and refused again"
install told --session-root told
expect install-told.txt '"session_root": "told"'
step told
install off --session-root off
expect install-off.txt '"session_root": "off"'
step off
install refused --session-root refused
expect_none install-refused.txt '"session_root"'
step default

echo "13. A held sudo under a flood"
step late

echo "14. Uninstall"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
expect uninstall.txt "left: none"
step after

echo "15. Clean, and the results"
step clean
g "cat $base/results" > "$out/results.txt"
mkdir -p "$out/run"
g "tar -C $base/run-$run -cf - ." | tar -xf - -C "$out/run" 2> /dev/null || true
cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED' "$out/results.txt" || true)"
passed="$(grep -c -E ': ok ' "$out/results.txt" || true)"
echo "   failures: $bad; cases passed: $passed, at least $FLOOR wanted"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -ge "$FLOOR" ]; then
	echo "A session becoming root and the privacy database in $vm: every check passed, $passed cases, at least $FLOOR wanted."
else
	echo "A session becoming root and the privacy database in $vm: not every check passed."
	status=1
fi
exit "$status"
