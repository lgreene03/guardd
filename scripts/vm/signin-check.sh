#!/bin/sh
# The SSH new-host tell (R-039) on macOS, in a VM, from a clean install, as
# the developer, admin, logged in at the screen, with a stand-in agent
# session: a copy of /bin/sh that guardd takes for a Claude Code session's
# root (scripts/vm/guest/signin.sh):
#   - a session's first sign-in to a host key is told once under R-039,
#     with the fingerprint and what ssh was given to reach; a second sign-in
#     to the same host is not told, a second host is, and so is the first
#     sign-in of each later session to a host the account knows;
#   - nine new hosts from one session in an hour: eight told and one line;
#   - the developer's own sign-in is not told and nothing is recorded outside
#     every session;
#   - the record of signed-in hosts is root's, mode 600, kept from a session,
#     read again when guardd starts, and gone with Guard's folder at
#     uninstall;
#   - R-039 refuses nothing, charges no tripwire, names no process outside a
#     session; guard log says each in its own words.
#
# Benign: stand-in keys and twelve private sshds of admin's on 127.0.0.1,
# ports 2301 to 2312, made in the check's folder, /Users/Shared/signin-check,
# which is left, its private keys removed by name and the stand-in key
# unloaded; nothing downloaded; nothing deleted recursively. Start the VM
# contained (scripts/vm/start-contained.sh), admin logged in at the screen.
# Run from the repository root, as a program: the file is executable.
# Usage: scripts/vm/signin-check.sh VM OUT
#   scripts/vm/signin-check.sh tahoe-base results/signin-macos26
set -eu

usage="usage: signin-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/signin-check
run="$(date -u +%Y%m%dT%H%M%SZ)"
# The cases the guest script makes, each a check, and the driver's own:
# fewer passes than this and a step did not run.
FLOOR=51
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
	g "SIGNIN_RUN=$run sh $guest/signin.sh clean" > "$out/clean.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

status=0
step() { g "SIGNIN_RUN=$run sh $guest/signin.sh $1" || status=1; }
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

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers; /usr/bin/ssh -V 2>&1" > "$out/versions.txt"

echo "3. The check's folder, the stand-in session, and Guard removed if an earlier run left it"
g "sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-before.txt" 2>&1 || true
step before

echo "4. Install Guard, its SSH agent on by default for admin"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
step installed

echo "5. A session's first sign-in to a host, and again, and a second host"
step first
step again
step second
echo "6. The developer's own sign-in"
step developer
echo "7. Nine new hosts from one session"
step flood
echo "8. The record, its file and what a session may do to it"
step file
step unreadable
echo "9. Nothing refused, nothing charged, nothing outside a session"
step never
echo "10. guard log's words"
step words
echo "11. guardd stopped and started again, the record removed"
step restart

echo "12. Uninstall"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
expect uninstall.txt "left: none"
step after

echo "13. Clean, and the results"
g "SIGNIN_RUN=$run sh $guest/signin.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "cat $base/results" > "$out/results.txt"
# The run's own files, but no key: the private keys are gone at clean, and
# every file fetched is searched for one first.
private="$(g "grep -r -l -e 'PRIVATE KEY' $base/run-$run | wc -l" | tr -d ' ')"
if [ "$private" -eq 0 ]; then
	mkdir -p "$out/run"
	g "tar -C $base/run-$run -cf - ." | tar -xf - -C "$out/run"
else
	echo "   NOTE: $private file(s) in the run's folder hold a private key, so none is fetched"
	status=1
fi
cat "$out/results.txt"
bad="$(grep -c -F ': FAILED ' "$out/results.txt" || true)"
passed="$(grep -c -E ': ok ' "$out/results.txt" || true)"
echo "   failures: $bad; cases passed: $passed, at least $FLOOR wanted"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -ge "$FLOOR" ]; then
	echo "The SSH new-host tell in $vm: every check passed, $passed cases, at least $FLOOR wanted."
else
	echo "The SSH new-host tell in $vm: not every check passed."
	status=1
fi
exit "$status"
