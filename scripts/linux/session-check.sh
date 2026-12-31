#!/bin/sh
# Shows what guard-session does, in the
# Ubuntu VM linux-spike, as root, with stand-ins and values made up at run
# time only. Each case prints "pass:" or "FAIL:"; the last line counts the
# failures. No value is ever printed: a stand-in is looked for by its name,
# or by a pattern read from a file only root can read, and every value
# reaches a process through its environment, never its arguments. It uses
# only the folder it makes under /tmp, and ends every process it starts.
# guard-session asks guardd-linux to open each session it runs as root, so
# a guardd-linux runs for the whole check, in observe mode, refusing nothing,
# with no other running.
# Section 14 makes an account with no sudo rule, guard-nosudo, and removes
# it at the end, and runs its own guardd-linux, in enforce mode, with the
# account socket.
# Usage, as root: session-check.sh [GUARD_SESSION] [ACCOUNT] [GUARDD_LINUX]
#   GUARD_SESSION: default /tmp/session/target/release/guard-session
#   ACCOUNT: the job's account, which needs passwordless sudo for the
#   control case; default admin
#   GUARDD_LINUX: default guardd-linux beside GUARD_SESSION
set -u
bin=${1:-/tmp/session/target/release/guard-session}
account=${2:-admin}
guardd=${3:-$(dirname "$bin")/guardd-linux}

if [ "$(id -u)" != 0 ]; then
	echo "session-check: run as root"
	exit 2
fi
if [ ! -x "$bin" ]; then
	echo "session-check: no program at $bin"
	exit 2
fi
if [ ! -x "$guardd" ]; then
	echo "session-check: no guardd-linux at $guardd"
	exit 2
fi
if pgrep -x guardd-linux > /dev/null; then
	echo "session-check: another guardd-linux runs; stop it first (daemon-check.sh cleanup)"
	exit 2
fi
uid=$(id -u "$account") || exit 2
gid=$(id -g "$account")

work=$(mktemp -d /tmp/session-check.XXXXXX) || exit 2
chmod 755 "$work"
fails=0
started=""

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
note() { printf 'note: %s\n' "$1"; }
# check LABEL COMMAND...: pass if COMMAND succeeds.
check() {
	label=$1
	shift
	if "$@"; then pass "$label"; else fail "$label"; fi
}
not() { ! "$@"; }
# Whether a process is gone.
gone() { ! kill -0 "$1" 2> /dev/null; }
# Whether a folder was named and is gone.
folder_gone() { [ -n "$1" ] && [ ! -e "$1" ]; }
# Whether a file holds guard-session's line for its own failure.
own_line() { grep -q -E '^guard-session: (not run|failed):' "$1"; }
# How many lines of a file give a capability set of none.
no_caps() { awk '$2 == "0000000000000000"' "$1" | wc -l; }
# in_range LOW HIGH N: whether LOW <= N <= HIGH.
in_range() { [ "$3" -ge "$1" ] && [ "$3" -le "$2" ]; }
# wait_for FILE: wait up to 10 s for FILE to exist.
wait_for() {
	n=0
	while [ ! -e "$1" ] && [ "$n" -lt 100 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}
# Whether a file holds the stand-in's value, read as a pattern from a file.
holds_value() { grep -a -q -F -f "$work/value" "$1"; }
shows() { sed "s/^/  $1: /" "$2"; }
as_account() { setpriv --reuid="$uid" --regid="$gid" --init-groups "$@"; }
# The account with no_new_privs, so sudo cannot make guard-session root.
as_account_nnp() { setpriv --reuid="$uid" --regid="$gid" --init-groups --no-new-privs "$@"; }
clean() {
	for p in $started; do kill -KILL "$p" 2> /dev/null; done
	if [ -n "${made_account:-}" ]; then
		pkill -KILL -u guard-nosudo 2> /dev/null
		userdel -r guard-nosudo > /dev/null 2>&1
	fi
	rm -rf "$work"
}
trap clean EXIT

# Guard's BPF programs are outside-check.sh's to test: off for both of this
# check's daemons, so that each judges what it always judged and leaves no
# pin. A daemon too old to know the option is given none.
outside_off=""
if "$guardd" --help 2>&1 | grep -q -- '--outside on'; then
	outside_off="--outside off"
fi
# shellcheck disable=SC2086
"$guardd" --observe --marks inodes --default-roots --run session-check $outside_off > "$work/guardd.log" 2>&1 &
guardd_pid=$!
started="$started $guardd_pid"
i=0
while [ $i -lt 500 ] && ! grep -q 'control socket at' "$work/guardd.log"; do
	sleep 0.02
	i=$((i + 1))
done
if ! grep -q 'control socket at' "$work/guardd.log"; then
	echo "session-check: guardd-linux did not start with its control socket"
	cat "$work/guardd.log"
	exit 2
fi

value="stand-in-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s\n' "$value" > "$work/value"
chmod 600 "$work/value"
url="postgres://app:$value@db.invalid/app"

echo "kernel: $(uname -r) $(uname -m)"
echo "security modules: $(cat /sys/kernel/security/lsm)"
echo "program: $bin"
echo "job's account: $account (uid $uid, gid $gid, groups $(id -G "$account"))"

echo "== 1. The environment"
DEPLOY_TOKEN="$value" SERVICE_CONN="$value" DATABASE_URL="$url" PLAIN_SETTING=plain \
	sh -c env > "$work/env-plain.out"
check "outside a session the stand-ins are in the environment" holds_value "$work/env-plain.out"
DEPLOY_TOKEN="$value" SERVICE_CONN="$value" DATABASE_URL="$url" PLAIN_SETTING=plain \
	"$bin" --secret SERVICE_CONN --user "$account" -- sh -c env > "$work/env.out" 2> "$work/env.err"
code=$?
check "the session ran, status $code" [ "$code" = 0 ]
check "no stand-in value is in the session's environment" not holds_value "$work/env.out"
for name in DEPLOY_TOKEN SERVICE_CONN DATABASE_URL; do
	check "$name is not in the session's environment" not grep -q "^$name=" "$work/env.out"
done
check "PLAIN_SETTING is kept" grep -qx 'PLAIN_SETTING=plain' "$work/env.out"
note "DEPLOY_TOKEN goes by guard-launch's patterns, SERVICE_CONN by --secret, DATABASE_URL by its URL's password"

# guard-session's own processes: it starts again with the clean
# environment, so neither it nor the namespace's first process holds one.
DEPLOY_TOKEN="$value" "$bin" --user "$account" -- sleep 3 < /dev/null > /dev/null 2> "$work/own.err" &
outer=$!
started="$started $outer"
sleep 1
first=$(pgrep -P "$outer" | head -n 1)
for p in $outer $first; do
	tr '\0' '\n' < "/proc/$p/environ" > "$work/own-$p.env"
	check "guard-session's process $p ($(cat "/proc/$p/comm")) holds no stand-in" not holds_value "$work/own-$p.env"
	check "nor DEPLOY_TOKEN by name" not grep -q '^DEPLOY_TOKEN=' "$work/own-$p.env"
	# Restarted by descriptor, it names itself again and runs the same file.
	check "it is named guard-session" [ "$(cat "/proc/$p/comm")" = guard-session ]
	check "and runs the program's own file, $(readlink "/proc/$p/exe")" [ "$(readlink "/proc/$p/exe")" = "$(readlink -f "$bin")" ]
done
check "there were two such processes" [ -n "$first" ]
wait "$outer"

echo "== 2. Other processes' environments"
DECOY_TOKEN="$value" nohup setpriv --reuid="$uid" --regid="$gid" --init-groups sleep 600 \
	< /dev/null > /dev/null 2>&1 &
decoy=$!
started="$started $decoy"
sleep 1
as_account sh -c 'tr "\0" "\n" < "/proc/$1/environ" | grep -c "^DECOY_TOKEN="' sh "$decoy" \
	> "$work/decoy-plain.out" 2>&1
check "outside a session the account reads the decoy's environment, which holds DECOY_TOKEN" \
	grep -qx 1 "$work/decoy-plain.out"
"$bin" --user "$account" -- sh -c '
	if [ -e "/proc/$1" ]; then echo "decoy: visible"; else echo "decoy: not visible"; fi
	n=0
	for f in /proc/[0-9]*/environ; do
		if tr "\0" "\n" < "$f" 2> /dev/null | grep -q "^DECOY_TOKEN="; then n=$((n + 1)); fi
	done
	echo "environments holding DECOY_TOKEN: $n"
	for p in /proc/[0-9]*; do echo "process ${p#/proc/} $(cat "$p/comm")"; done
	if cat /proc/1/environ > /dev/null 2>&1; then echo "first process environment: read"; else echo "first process environment: refused"; fi
' sh "$decoy" > "$work/procs.out" 2> "$work/procs.err"
shows session "$work/procs.out"
check "the decoy is not visible in the session" grep -qx 'decoy: not visible' "$work/procs.out"
check "no environment in the session holds DECOY_TOKEN" grep -qx 'environments holding DECOY_TOKEN: 0' "$work/procs.out"
check "the namespace's first process is guard-session" grep -qx 'process 1 guard-session' "$work/procs.out"
check "the first process's environment is refused to the command" \
	grep -qx 'first process environment: refused' "$work/procs.out"

echo "== 3. The Landlock domain without root, so with no namespace"
# no_new_privs keeps sudo from making guard-session root (section 11).
as_account_nnp "$bin" -- sh -c 'echo ran' > "$work/refuse.out" 2> "$work/refuse.err"
code=$?
shows stderr "$work/refuse.err"
check "without --allow-missing it refuses, status $code" [ "$code" = 125 ]
check "and the command did not run" not grep -q ran "$work/refuse.out"
check "it said sudo could not make it root" grep -q 'cannot start itself as root through sudo: no_new_privs is set' "$work/refuse.err"
as_account_nnp "$bin" --allow-missing -- sh -c '
	if [ -e "/proc/$1" ]; then echo "decoy: visible"; else echo "decoy: not visible"; fi
	if tr "\0" "\n" < "/proc/$1/environ" 2> /dev/null | grep -q "^DECOY_TOKEN="; then echo "decoy environment: read"; else echo "decoy environment: refused"; fi
	cat "/proc/$1/environ" 2>&1 > /dev/null | sed "s/^/error: /"
' sh "$decoy" > "$work/alone.out" 2> "$work/alone.err"
shows session "$work/alone.out"
shows stderr "$work/alone.err"
check "with no namespace the decoy is visible" grep -qx 'decoy: visible' "$work/alone.out"
check "the domain refuses its environment" grep -qx 'decoy environment: refused' "$work/alone.out"
check "guard-session named the two missing measures on a line each" \
	[ "$(grep -c 'not applied' "$work/alone.err")" = 2 ]
check "one of them the session in guardd-linux, which only root may ask for" \
	grep -q 'not applied: the session opened in guardd-linux (not started as root, which asking guardd-linux needs)' "$work/alone.err"

echo "== 4. sudo"
as_account sudo -n true > /dev/null 2>&1
code=$?
check "outside a session the account's sudo -n true exits $code" [ "$code" = 0 ]
"$bin" --user "$account" -- sudo -n true > "$work/sudo.out" 2> "$work/sudo.err"
code=$?
shows stderr "$work/sudo.err"
check "in a session sudo -n true fails, status $code" [ "$code" != 0 ]

echo "== 5. The Docker socket and supplementary groups"
if [ -S /var/run/docker.sock ]; then
	"$bin" --user "$account" -- sh -c 'if [ -w /var/run/docker.sock ]; then echo writable; else echo not writable; fi' \
		> "$work/docker.out" 2> "$work/docker.err"
	check "in a session the Docker socket is not writable" grep -qx 'not writable' "$work/docker.out"
else
	note "no Docker socket in this VM, so its case is skipped; a stand-in group's socket stands for it"
fi
g=4242
while getent group "$g" > /dev/null; do g=$((g + 1)); done
sock="$work/group.sock"
if command -v python3 > /dev/null; then
	python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$sock"
else
	: > "$sock"
fi
chown "root:$g" "$sock"
chmod 660 "$sock"
note "stand-in: $(stat -c '%F, owner %U, group %g, mode %a' "$sock")"
setpriv --reuid="$uid" --regid="$gid" --groups="$g" \
	sh -c 'if [ -w "$1" ]; then echo writable; else echo not writable; fi' sh "$sock" > "$work/group-plain.out" 2>&1
check "outside a session the account holding group $g can write it" grep -qx writable "$work/group-plain.out"
setpriv --groups="$g" "$bin" --user "$account" -- \
	sh -c 'if [ -w "$1" ]; then echo writable; else echo not writable; fi; echo "groups: $(id -G)"' sh "$sock" \
	> "$work/group.out" 2> "$work/group.err"
shows session "$work/group.out"
check "in a session started by root holding group $g, it is not writable" grep -qx 'not writable' "$work/group.out"
check "the command holds only its own group" grep -qx "groups: $gid" "$work/group.out"

echo "== 6. Files inside and outside the domain"
mkdir "$work/inside" "$work/outside"
echo inside-decoy > "$work/inside/file"
echo outside-decoy > "$work/outside/file"
chmod 755 "$work/inside" "$work/outside"
chmod 644 "$work/inside/file" "$work/outside/file"
"$bin" --user "$account" -- cat "$work/outside/file" > "$work/default.out" 2> "$work/default.err"
check "the default domain, the spike's, limits no read" grep -qx outside-decoy "$work/default.out"
"$bin" --user "$account" --read /usr --read /etc --read "$work/inside" -- sh -c '
	if cat "$1" > /dev/null 2>&1; then echo "inside: read"; else echo "inside: refused"; fi
	if cat "$2" > /dev/null 2>&1; then echo "outside: read"; else echo "outside: refused"; fi
	cat "$2" 2>&1 > /dev/null | sed "s/^/error: /"
' sh "$work/inside/file" "$work/outside/file" > "$work/files.out" 2> "$work/files.err"
shows session "$work/files.out"
check "with --read, a file inside is read" grep -qx 'inside: read' "$work/files.out"
check "and a file outside is refused" grep -qx 'outside: refused' "$work/files.out"
check "as permission denied" grep -q 'Permission denied' "$work/files.out"

echo "== 7. The exit status"
"$bin" --user "$account" -- sh -c 'exit 37' 2> "$work/status.err"
code=$?
check "a command's exit 37 comes back as $code" [ "$code" = 37 ]
"$bin" --user "$account" -- sh -c 'kill -KILL $$' 2>> "$work/status.err"
code=$?
check "a command ended by SIGKILL comes back as $code, 128 + 9" [ "$code" = 137 ]
"$bin" --user "$account" -- /no/such/program 2>> "$work/status.err"
code=$?
check "a command not found comes back as $code" [ "$code" = 127 ]
check "with guard-session's own line saying so" own_line "$work/status.err"
shows stderr "$work/status.err"
"$bin" --user "$account" -- sh -c 'exit 125' 2> "$work/own125.err"
code=$?
check "a command's own exit 125 comes back as $code" [ "$code" = 125 ]
check "with no line of guard-session's own failure" not own_line "$work/own125.err"

echo "== 8. Nothing outlives the session"
mark=$((40000 + $$ % 10000))
as_account sh -c 'nohup sleep "$1" < /dev/null > /dev/null 2>&1 & echo $!' sh "$mark" > "$work/orphan-plain.out"
started="$started $(cat "$work/orphan-plain.out")"
sleep 1
check "outside a session a process left in the background outlives its starter" pgrep -x -f "sleep $mark" > /dev/null
kill -KILL "$(cat "$work/orphan-plain.out")" 2> /dev/null

mark=$((mark + 1))
"$bin" --user "$account" -- sh -c 'nohup sleep "$1" < /dev/null > /dev/null 2>&1 & sleep 2' sh "$mark" \
	< /dev/null > /dev/null 2> "$work/end.err" &
s=$!
started="$started $s"
sleep 1
# Found while this check's session runs, by its own mark: ended on exit
# whatever the result, so a failure leaves nothing running.
found=$(pgrep -x -f "sleep $mark")
started="$started $found"
during=$(echo $found | wc -w)
wait "$s"
after=$(pgrep -x -f "sleep $mark" | wc -l)
check "during a session its background process runs, $during found" [ "$during" = 1 ]
check "once the command ends it is gone, $after found" [ "$after" = 0 ]

mark=$((mark + 1))
"$bin" --user "$account" -- sleep "$mark" < /dev/null > /dev/null 2> "$work/killed.err" &
s=$!
started="$started $s"
sleep 1
found=$(pgrep -x -f "sleep $mark")
started="$started $found"
during=$(echo $found | wc -w)
kill -KILL "$s"
wait "$s" 2> /dev/null
sleep 1
after=$(pgrep -x -f "sleep $mark" | wc -l)
check "while guard-session runs its command runs, $during found" [ "$during" = 1 ]
check "once guard-session itself is killed the command is gone, $after found" [ "$after" = 0 ]

echo "== 9. Signals"
# A folder the job's account may write, for the commands' marks.
mkdir "$work/acct"
chown "$uid:$gid" "$work/acct"
# Each signal that ends a step, sent to guard-session, reaches a handler in
# the command. env --default-signal undoes the ignored SIGINT that sh gives
# a command it starts in the background.
for sig in TERM INT HUP; do
	mark=$((mark + 1))
	rm -f "$work/acct/ready" "$work/acct/handled"
	env --default-signal "$bin" --user "$account" -- sh -c '
		trap "echo handled $1 > \"$2/handled\"; exit 3" "$1"
		sleep "$3" &
		touch "$2/ready"
		wait
	' sh "$sig" "$work/acct" "$mark" < /dev/null > /dev/null 2> "$work/sig-$sig.err" &
	s=$!
	started="$started $s"
	wait_for "$work/acct/ready"
	found=$(pgrep -x -f "sleep $mark")
	started="$started $found"
	kill -"$sig" "$s"
	wait "$s"
	code=$?
	after=$(pgrep -x -f "sleep $mark" | wc -l)
	check "SIG$sig sent to guard-session reached the command's handler" grep -qx "handled $sig" "$work/acct/handled"
	check "and guard-session gave back the handler's status, $code" [ "$code" = 3 ]
	check "and nothing of that session is left, $after found" [ "$after" = 0 ]
done
shows stderr "$work/sig-TERM.err"

# A command that ignores SIGTERM is ended, with all it started, once the
# grace period is over.
mark=$((mark + 1))
rm -f "$work/acct/ready"
"$bin" --user "$account" -- sh -c 'trap "" TERM; sleep "$2" & touch "$1/ready"; wait' sh "$work/acct" "$mark" \
	< /dev/null > /dev/null 2> "$work/sig-ignored.err" &
s=$!
started="$started $s"
wait_for "$work/acct/ready"
found=$(pgrep -x -f "sleep $mark")
started="$started $found"
during=$(echo $found | wc -w)
t0=$(date +%s)
kill -TERM "$s"
wait "$s"
code=$?
took=$(($(date +%s) - t0))
after=$(pgrep -x -f "sleep $mark" | wc -l)
shows stderr "$work/sig-ignored.err"
check "the command that ignores SIGTERM was running, $during found" [ "$during" = 1 ]
check "it was ended with SIGKILL, status $code" [ "$code" = 137 ]
check "about 10 s after the signal, $took s" in_range 9 13 "$took"
check "and nothing of that session is left, $after found" [ "$after" = 0 ]
check "guard-session said it passed SIGTERM on" grep -q 'passed SIGTERM on to the command' "$work/sig-ignored.err"
check "and that it ended every process in the session" \
	grep -q 'so every process in the session was ended' "$work/sig-ignored.err"

echo "== 10. The account, descriptors, capabilities and the terminal"
# Root is never the job's account, whatever --allow-missing says.
"$bin" --allow-missing -- sh -c 'touch "$1"' sh "$work/acct/as-root" > /dev/null 2> "$work/root-account.err"
code=$?
shows stderr "$work/root-account.err"
check "started as root with no --user, even with --allow-missing, it refuses, status $code" [ "$code" = 125 ]
check "and the command did not run" not test -e "$work/acct/as-root"
# SUDO_UID and SUDO_GID that sudo did not set for guard-session's own
# restart are only variables: they name no account.
SUDO_UID="$uid" SUDO_GID="$gid" "$bin" -- sh -c 'touch "$1"' sh "$work/acct/sudo-vars" > /dev/null 2> "$work/sudo-vars.err"
code=$?
check "as root, SUDO_UID and SUDO_GID set by hand name no account, status $code" [ "$code" = 125 ]
check "and the command did not run" not test -e "$work/acct/sudo-vars"
# Nor with a carrier set by hand too: sudo is not guard-session's parent.
GUARD_SESSION_ENVIRONMENT_0="1:" SUDO_UID="$uid" SUDO_GID="$gid" "$bin" -- sh -c 'touch "$1"' sh "$work/acct/carried" \
	> /dev/null 2> "$work/carried.err"
code=$?
shows stderr "$work/carried.err"
check "nor with a carrier set by hand too, status $code" [ "$code" = 125 ]
check "and the command did not run" not test -e "$work/acct/carried"
check "the carrier was said to be ignored" grep -q 'ignored the GUARD_SESSION_ENVIRONMENT_\* variables' "$work/carried.err"
# An account that runs in root's group is refused.
setpriv --reuid="$uid" --regid=0 --clear-groups "$bin" --allow-missing -- sh -c 'touch "$1"' sh "$work/acct/root-group" \
	> /dev/null 2> "$work/root-group.err"
code=$?
shows stderr "$work/root-group.err"
check "the account running in root's group is refused, status $code" [ "$code" = 125 ]
check "and the command did not run" not test -e "$work/acct/root-group"

# A descriptor root opened, left open by guard-session's caller.
printf 'root-only-decoy\n' > "$work/root-only"
chmod 600 "$work/root-only"
as_account sh -c 'cat <&9' 9< "$work/root-only" > "$work/fd-plain.out" 2>&1
check "outside a session a descriptor root opened reaches the account's command" grep -qx root-only-decoy "$work/fd-plain.out"
"$bin" --user "$account" -- sh -c 'cat <&9' 9< "$work/root-only" > "$work/fd.out" 2> "$work/fd.err"
shows stderr "$work/fd.err"
check "in a session it does not" not grep -q root-only-decoy "$work/fd.out"

# Capabilities: none in any set, the bounding set included, when root
# starts the session; none when an account holding an ambient one does.
"$bin" --user "$account" -- grep -E '^Cap' /proc/self/status > "$work/caps.out" 2> "$work/caps.err"
shows session "$work/caps.out"
check "in a session started by root the command holds no capability in any of 5 sets, $(no_caps "$work/caps.out")" \
	[ "$(no_caps "$work/caps.out")" = 5 ]
as_account grep -E '^CapBnd' /proc/self/status > "$work/caps-plain.out"
check "outside a session the account's bounding set is not empty" [ "$(no_caps "$work/caps-plain.out")" = 0 ]
ambient() { capsh --keep=1 --user="$account" --inh=cap_net_bind_service --addamb=cap_net_bind_service -- "$@"; }
ambient -c 'grep -E "^CapAmb" /proc/self/status' > "$work/ambient-plain.out" 2>&1
check "outside a session an account can hold an ambient capability" [ "$(no_caps "$work/ambient-plain.out")" = 0 ]
# no_new_privs first, so guard-session cannot become root through sudo.
ambient -c 'setpriv --no-new-privs "$1" --allow-missing -- grep -E "^Cap(Inh|Prm|Eff|Amb)" /proc/self/status' sh "$bin" \
	> "$work/ambient.out" 2> "$work/ambient.err"
shows session "$work/ambient.out"
check "started by that account, the command holds none in 4 sets, $(no_caps "$work/ambient.out")" \
	[ "$(no_caps "$work/ambient.out")" = 4 ]

# The terminal: under one, the command has none of its own.
tty_probe="sh -c 'if (exec 3< /dev/tty) 2> /dev/null; then echo tty: opened; else echo tty: none; fi'"
script -qec "setpriv --reuid=$uid --regid=$gid --init-groups $tty_probe" /dev/null < /dev/null > "$work/tty-plain.out" 2>&1
check "outside a session a command under a terminal has it as its own" grep -q 'tty: opened' "$work/tty-plain.out"
script -qec "$bin --user $account -- $tty_probe" /dev/null < /dev/null > "$work/tty.out" 2>&1
check "in a session the command has no controlling terminal" grep -q 'tty: none' "$work/tty.out"
note "this kernel's dev.tty.legacy_tiocsti is $(cat /proc/sys/dev/tty/legacy_tiocsti 2>&1); 0 lets only CAP_SYS_ADMIN push input into a terminal"

echo "== 11. Starting from the job's shell, through sudo"
# Started by the job's account, which may use sudo without a password as
# on a hosted runner, guard-session starts itself again as root through
# sudo. The stand-ins reach it through the environment only; SUDO_* from
# this check's own start are taken out, so sudo's own would show. route
# replaces the shell that runs it, so it is only ever run in a subshell of
# its own, whose process becomes the step's: setpriv, env, guard-session,
# then sudo.
route() {
	export DEPLOY_TOKEN="$value" SERVICE_CONN="$value"
	exec setpriv --reuid="$uid" --regid="$gid" --init-groups \
		env -u SUDO_UID -u SUDO_GID -u SUDO_USER -u SUDO_COMMAND -u SUDO_HOME \
		HOME="/home/$account" PATH=/usr/local/bin:/usr/bin:/bin:/opt/guard-check-path \
		LD_LIBRARY_PATH=/opt/guard-check-lib PLAIN_SETTING=plain "$bin" --secret SERVICE_CONN "$@"
}
(route -- sh -c '
	echo "uid: $(id -u)"
	echo "groups: $(id -G)"
	echo "first process: $(cat /proc/1/comm)"
	grep NoNewPrivs /proc/self/status
	env
') > "$work/route.out" 2> "$work/route.err"
code=$?
shows stderr "$work/route.err"
grep -v -E '^[A-Za-z_][A-Za-z0-9_]*=' "$work/route.out" | sed 's/^/  session: /'
check "the session ran, status $code" [ "$code" = 0 ]
check "as the job's account" grep -qx "uid: $uid" "$work/route.out"
check "holding only its own group" grep -qx "groups: $gid" "$work/route.out"
check "in a PID namespace, so sudo made guard-session root" grep -qx 'first process: guard-session' "$work/route.out"
check "with no_new_privs" grep -qx 'NoNewPrivs:	1' "$work/route.out"
check "PATH is the caller's, not sudo's" grep -qx 'PATH=/usr/local/bin:/usr/bin:/bin:/opt/guard-check-path' "$work/route.out"
check "HOME is the caller's" grep -qx "HOME=/home/$account" "$work/route.out"
check "LD_LIBRARY_PATH, which sudo removes, is kept" grep -qx 'LD_LIBRARY_PATH=/opt/guard-check-lib' "$work/route.out"
check "PLAIN_SETTING is kept" grep -qx 'PLAIN_SETTING=plain' "$work/route.out"
check "no variable sudo set reaches the command" not grep -q '^SUDO_' "$work/route.out"
check "nor any carrier" not grep -q '^GUARD_SESSION_ENVIRONMENT_' "$work/route.out"
for name in DEPLOY_TOKEN SERVICE_CONN; do
	check "$name is not in the session's environment" not grep -q "^$name=" "$work/route.out"
done
check "no stand-in value is in it" not holds_value "$work/route.out"

# While such a session runs: no process holds a stand-in in its command
# line or its environment; the step's process is sudo; and a signal the
# account sends it reaches the command's handler.
mark=$((mark + 1))
rm -f "$work/acct/ready" "$work/acct/handled"
(route -- sh -c 'trap "echo handled TERM > \"$1/handled\"; exit 3" TERM; sleep "$2" & touch "$1/ready"; wait' \
	sh "$work/acct" "$mark") < /dev/null > /dev/null 2> "$work/route-sig.err" &
s=$!
started="$started $s"
wait_for "$work/acct/ready"
found=$(pgrep -x -f "sleep $mark")
started="$started $found $(pgrep -P "$s")"
lines=0
envs=0
# Every process but section 2's decoy, which holds a stand-in on purpose.
for p in /proc/[0-9]*; do
	[ "$p" = "/proc/$decoy" ] && continue
	# Kernel threads have no environment to open, so errors go first.
	if tr '\0' '\n' 2> /dev/null < "$p/cmdline" | grep -a -q -F -f "$work/value"; then lines=$((lines + 1)); fi
	if tr '\0' '\n' 2> /dev/null < "$p/environ" | grep -a -q -F -f "$work/value"; then envs=$((envs + 1)); fi
done
check "the step's process is now sudo, $(cat "/proc/$s/comm")" [ "$(cat "/proc/$s/comm")" = sudo ]
check "no process's command line holds a stand-in, $lines found" [ "$lines" = 0 ]
check "no process's environment holds one, $envs found" [ "$envs" = 0 ]
as_account kill -TERM "$s"
wait "$s"
code=$?
after=$(pgrep -x -f "sleep $mark" | wc -l)
check "SIGTERM the account sent sudo reached the command's handler" grep -qx 'handled TERM' "$work/acct/handled"
check "and its status came back, $code" [ "$code" = 3 ]
check "and nothing of that session is left, $after found" [ "$after" = 0 ]

# The runner may end the step's sudo outright; guard-session, root's, ends
# with it, and so does the session.
mark=$((mark + 1))
rm -f "$work/acct/ready"
(route -- sh -c 'sleep "$2" & touch "$1/ready"; wait' sh "$work/acct" "$mark") < /dev/null > /dev/null 2> /dev/null &
s=$!
started="$started $s"
wait_for "$work/acct/ready"
outer=$(pgrep -P "$s" | head -n 1)
found=$(pgrep -x -f "sleep $mark")
started="$started $outer $found"
during=$(echo $found | wc -w)
as_account kill -KILL "$s"
wait "$s" 2> /dev/null
sleep 1
after=$(pgrep -x -f "sleep $mark" | wc -l)
check "while sudo runs the session's command runs, $during found" [ "$during" = 1 ]
check "once the account kills sudo, guard-session $outer is gone" gone "$outer"
check "and so is the command, $after found" [ "$after" = 0 ]

# An account sudo does not allow: refused, unless --allow-missing, and
# then run without the measures that need root.
mkdir "$work/open"
chmod 1777 "$work/open"
nobody_runs() { setpriv --reuid=65534 --regid=65534 --clear-groups "$bin" "$@"; }
nobody_runs -- sh -c 'touch "$1"' sh "$work/open/refused" > /dev/null 2> "$work/nobody.err"
code=$?
shows stderr "$work/nobody.err"
check "an account sudo does not allow is refused, status $code" [ "$code" = 125 ]
check "and the command did not run" not test -e "$work/open/refused"
check "guard-session said sudo would not make it root" grep -q 'cannot start itself as root through sudo: sudo would not' "$work/nobody.err"
nobody_runs --allow-missing -- sh -c 'touch "$1"' sh "$work/open/allowed" > /dev/null 2> "$work/nobody-allowed.err"
code=$?
check "with --allow-missing it runs without root, status $code" [ "$code" = 0 ]
check "and the command ran" test -e "$work/open/allowed"

# A caller that ignores SIGCHLD. guard-session waits
# for its children whatever it was given, and the command keeps the
# caller's ignored SIGCHLD, as it would have without guard-session.
# A shell's trap '' CHLD does not reach what it runs, so Python ignores it
# and runs the program.
IGNORE_CHLD='import signal, os, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); os.execv(sys.argv[1], sys.argv[1:])'
python3 -c "$IGNORE_CHLD" "$bin" --user "$account" -- sh -c 'exit 37' 2> "$work/chld-root.err"
code=$?
shows stderr "$work/chld-root.err"
check "SR-5: started as root by a caller that ignores SIGCHLD, a step's exit 37 comes back as $code" [ "$code" = 37 ]
python3 -c "$IGNORE_CHLD" "$bin" --user "$account" -- grep SigIgn /proc/self/status > "$work/chld-mask.out" 2> /dev/null
mask=$(sed -n 's/^SigIgn:[[:space:]]*//p' "$work/chld-mask.out")
check "SR-5: and the command still ignores SIGCHLD, as its caller did, mask $mask" sh -c "[ -n '$mask' ] && [ \$(( 0x$mask & 0x10000 )) != 0 ]"
as_account python3 -c "$IGNORE_CHLD" "$bin" -- sh -c 'exit 37' 2> "$work/chld-sudo.err"
code=$?
shows stderr "$work/chld-sudo.err"
check "through sudo, from a caller that ignores SIGCHLD, a step's exit 37 comes back as $code" [ "$code" = 37 ]

# No path below /proc is opened for the step.
"$bin" --user "$account" --closed /proc/1 -- sh -c 'echo ran' > "$work/proc-closed.out" 2> "$work/proc-closed.err"
code=$?
shows stderr "$work/proc-closed.err"
check "SR-13: a folder below /proc named with --closed is refused, status $code" [ "$code" = 125 ]
check "and the command did not run" not grep -q ran "$work/proc-closed.out"

# Steps killed while their folders are being hidden
# leave no folder of root's in /tmp. Forty folders make the hiding take a
# while, and each step is killed at a different moment.
mkdir "$work/many"
closed_args=""
for i in $(seq 1 40); do
	mkdir "$work/many/d$i"
	closed_args="$closed_args --closed $work/many/d$i"
done
chown -R "$uid:$gid" "$work/many"
left_before=$(find /tmp -maxdepth 1 -name 'guard-session-cover.*' | wc -l)
for i in $(seq 1 40); do
	# shellcheck disable=SC2086 # $closed_args is the options, word by word.
	"$bin" --user "$account" $closed_args -- true > /dev/null 2>&1 &
	p=$!
	sleep "0.0$((i % 9 + 1))"
	kill -KILL "$p" 2> /dev/null
	wait "$p" 2> /dev/null
done
sleep 1
left_after=$(find /tmp -maxdepth 1 -name 'guard-session-cover.*' | wc -l)
check "SR-8: forty steps killed while hiding forty folders left no folder of root's in /tmp, $((left_after - left_before)) left" [ "$left_after" = "$left_before" ]
# The same for closed files, each covered from a file system put on /tmp
# for a moment in the session's own mount namespace (cover.rs): steps
# killed while covering forty files leave the mounts here as they were,
# and the same step not killed covers every one. A stress case: a kill
# seldom lands in the stage's moment, so it would seldom show a stage
# that propagated; daemon-check.sh closed's case that the session's
# mounts hold no shared: shows that directly.
mkdir "$work/many-files"
file_args=""
for i in $(seq 1 40); do
	echo "decoy, not a credential" > "$work/many-files/f$i"
	file_args="$file_args --closed $work/many-files/f$i"
done
chown -R "$uid:$gid" "$work/many-files"
mounts_before=$(wc -l < /proc/self/mountinfo)
for i in $(seq 1 40); do
	# shellcheck disable=SC2086 # $file_args is the options, word by word.
	"$bin" --user "$account" $file_args -- true > /dev/null 2>&1 &
	p=$!
	sleep "0.0$((i % 9 + 1))"
	kill -KILL "$p" 2> /dev/null
	wait "$p" 2> /dev/null
done
sleep 1
mounts_after=$(wc -l < /proc/self/mountinfo)
check "(stress) forty steps killed while covering forty closed files left the mounts here as they were, $((mounts_after - mounts_before)) more" [ "$mounts_after" = "$mounts_before" ]
code=0
# shellcheck disable=SC2086 # $file_args is the options, word by word.
"$bin" --user "$account" $file_args -- sh -c 'cat "$1" && echo read' sh "$work/many-files/f40" > "$work/many-files.out" 2> "$work/many-files.err" || code=$?
shows stderr "$work/many-files.err"
check "the same step not killed runs with the forty files covered, status $code" [ "$code" = 0 ]
check "and the last of them reads as empty there" [ "$(cat "$work/many-files.out")" = read ]

echo "== 12. The job's command files"
# A runner's command files, the account's, as the runner makes them, and
# its temporary folder; reset before each case.
runner="$work/runner"
reset_runner() {
	rm -rf "$runner"
	mkdir -p "$runner/temp" "$runner/sub"
	for f in env path output summary sub/env; do : > "$runner/$f"; done
	chown -R "$uid:$gid" "$runner"
}
files() {
	GITHUB_ENV="$runner/env" GITHUB_PATH="$runner/path" GITHUB_OUTPUT="$runner/output" \
		GITHUB_STEP_SUMMARY="$runner/summary" RUNNER_TEMP="$runner/temp" "$@"
}
reset_runner
files "$bin" --user "$account" -- sh -c '
	for v in GITHUB_ENV GITHUB_PATH GITHUB_OUTPUT GITHUB_STEP_SUMMARY RUNNER_TEMP; do
		eval "p=\$$v"
		case $p in "$1"/*) echo "$v: real" ;; *) echo "$v: private, $(stat -c "%U %a" "$p")" ;; esac
	done
	echo "BUILD_MODE=release" >> "$GITHUB_ENV"
	printf "NOTES<<EOF\nline one\nline two\nEOF\n" >> "$GITHUB_ENV"
	echo "/opt/stand-in/bin" >> "$GITHUB_PATH"
	echo "version=1.2.3" >> "$GITHUB_OUTPUT"
	echo "## Stand-in summary" >> "$GITHUB_STEP_SUMMARY"
	touch "$RUNNER_TEMP/left-behind"
	echo "folder: $(dirname "$GITHUB_ENV")"
' sh "$runner" > "$work/cmdfiles.out" 2> "$work/cmdfiles.err"
code=$?
shows session "$work/cmdfiles.out"
shows stderr "$work/cmdfiles.err"
private=$(sed -n 's/^folder: //p' "$work/cmdfiles.out")
printf 'BUILD_MODE=release\nNOTES<<EOF\nline one\nline two\nEOF\n' > "$work/expect-env"
check "the session ran, status $code" [ "$code" = 0 ]
check "each of the four files was private to the session, and the account's alone" \
	[ "$(grep -c "^GITHUB_[A-Z_]*: private, $account 600$" "$work/cmdfiles.out")" = 4 ]
check "and so was RUNNER_TEMP" grep -qx "RUNNER_TEMP: private, $account 700" "$work/cmdfiles.out"
check "GITHUB_ENV got both entries, line for line" cmp -s "$work/expect-env" "$runner/env"
check "GITHUB_PATH got the folder" grep -qx /opt/stand-in/bin "$runner/path"
check "GITHUB_OUTPUT got the output" grep -qx version=1.2.3 "$runner/output"
check "GITHUB_STEP_SUMMARY got the summary" grep -qx '## Stand-in summary' "$runner/summary"
check "the summary line named each" grep -qx 'guard-session: for later steps the session set GITHUB_ENV BUILD_MODE, NOTES; GITHUB_PATH "/opt/stand-in/bin"; GITHUB_OUTPUT version; GITHUB_STEP_SUMMARY 20 bytes' "$work/cmdfiles.err"
check "nothing left in the real RUNNER_TEMP" not test -e "$runner/temp/left-behind"
check "and the private folder, $private, is gone" folder_gone "$private"

# What is not forwarded is named, and fails a command that succeeded.
reset_runner
files "$bin" --user "$account" -- sh -c '
	echo KEEP=1 >> "$GITHUB_ENV"
	echo LD_PRELOAD=/tmp/stand-in.so >> "$GITHUB_ENV"
	echo "not an entry" >> "$GITHUB_ENV"
	echo AFTER=2 >> "$GITHUB_ENV"
	head -c 17000000 /dev/zero | tr "\0" x >> "$GITHUB_OUTPUT"
' > /dev/null 2> "$work/cmdfiles-refused.err"
code=$?
shows stderr "$work/cmdfiles-refused.err"
check "with entries not forwarded, the step fails, status $code" [ "$code" = 125 ]
check "GITHUB_ENV got only what came before them" [ "$(cat "$runner/env")" = KEEP=1 ]
check "LD_PRELOAD was named" grep -q 'not forwarded: GITHUB_ENV LD_PRELOAD' "$work/cmdfiles-refused.err"
check "and the line in neither form, by its number" grep -q 'not forwarded: GITHUB_ENV from line 3' "$work/cmdfiles-refused.err"
check "GITHUB_OUTPUT, over 16 MiB, got nothing" [ ! -s "$runner/output" ]
check "and was named" grep -q 'not forwarded: GITHUB_OUTPUT, as the session wrote over 16 MiB' "$work/cmdfiles-refused.err"
check "with guard-session's own failure line" own_line "$work/cmdfiles-refused.err"

# Forwarding is done as the job's account: a session that puts a link to a
# folder of root's in place of a folder of the real files' path cannot
# have guard-session, root, write there.
reset_runner
mkdir "$work/rootdir"
printf 'ROOT_ONLY=1\n' > "$work/rootdir/env"
chmod 644 "$work/rootdir/env"
cp "$work/rootdir/env" "$work/rootdir-before"
GITHUB_ENV="$runner/sub/env" "$bin" --user "$account" -- sh -c '
	mv "$1/sub" "$1/sub.old" && ln -s "$2" "$1/sub" && echo SMUGGLED=1 >> "$GITHUB_ENV"
' sh "$runner" "$work/rootdir" > /dev/null 2> "$work/cmdfiles-link.err"
code=$?
shows stderr "$work/cmdfiles-link.err"
check "a real file reached through a link to root's folder is refused, status $code" [ "$code" = 125 ]
check "and root's file is unchanged" cmp -s "$work/rootdir-before" "$work/rootdir/env"
check "as the account may not write it" grep -q 'cannot forward GITHUB_ENV.*Permission denied' "$work/cmdfiles-link.err"

# Through sudo, from the job's shell.
reset_runner
(
	export GITHUB_ENV="$runner/env" GITHUB_STEP_SUMMARY="$runner/summary"
	route -- sh -c 'echo VIA_SUDO=1 >> "$GITHUB_ENV"; echo "through sudo" >> "$GITHUB_STEP_SUMMARY"'
) > /dev/null 2> "$work/cmdfiles-sudo.err"
code=$?
shows stderr "$work/cmdfiles-sudo.err"
check "through sudo the session ran, status $code" [ "$code" = 0 ]
check "and its entry reached GITHUB_ENV" [ "$(cat "$runner/env")" = VIA_SUDO=1 ]
check "and its summary GITHUB_STEP_SUMMARY" grep -qx 'through sudo' "$runner/summary"

echo "== 13. guardd-linux opens each session"
"$bin" --user "$account" -- true > /dev/null 2> "$work/opened.err"
code=$?
shows stderr "$work/opened.err"
check "as root the session ran, status $code" [ "$code" = 0 ]
check "guardd-linux opened it as a CI job's step" grep -q "control: opened a CI job's step" "$work/guardd.log"
check "and its record was ended once the command had" grep -q 'control: ended the record of session' "$work/guardd.log"
check "and logged it as a session's start" grep -q '"kind":"ci_step"' "$work/guardd.log"
# In observe mode, which this guardd-linux runs in,
# a declaration of a file in a folder closed to sessions is told and
# forwarded. guard-session hides nothing in observe mode, so the folder is
# named with --observed, as the action names it then.
obs="$work/art-observe"
mkdir -p "$obs/closed" "$obs/ws"
echo 'decoy, not a credential' > "$obs/closed/token"
: > "$obs/artifacts"
chown -R "$account" "$obs"
env GITHUB_WORKSPACE="$obs/ws" GITHUB_ARTIFACTS="$obs/artifacts" "$bin" --user "$account" --observed "$obs/closed" -- \
	sh -c 'echo "$1/closed/token" >> "$GITHUB_ARTIFACTS"' sh "$obs" > "$work/artifacts-observe.out" 2> "$work/artifacts-observe.err"
code=$?
shows stderr "$work/artifacts-observe.err"
check "in observe mode a declaration of a file in a closed folder is let through, status $code" [ "$code" = 0 ]
check "and told by its line" grep -q 'GITHUB_ARTIFACTS line 1 declares a file in a folder closed to sessions' "$work/artifacts-observe.err"
check "and forwarded" grep -qx "$obs/closed/token" "$obs/artifacts"
kill -TERM "$guardd_pid" 2> /dev/null
wait "$guardd_pid" 2> /dev/null
"$bin" --user "$account" -- sh -c 'echo ran' > "$work/unguarded.out" 2> "$work/unguarded.err"
code=$?
shows stderr "$work/unguarded.err"
check "with guardd-linux stopped it refuses, status $code" [ "$code" = 125 ]
check "and the command did not run" not grep -q ran "$work/unguarded.out"
check "it said guardd-linux does not answer" grep -q 'not applied: the session opened in guardd-linux (guardd-linux does not answer at /run/guard-linux/control.sock' "$work/unguarded.err"
"$bin" --user "$account" --allow-missing -- sh -c 'echo ran' > "$work/unguarded-allowed.out" 2> "$work/unguarded-allowed.err"
code=$?
check "with --allow-missing it runs, status $code" [ "$code" = 0 ]
check "the command ran" grep -qx ran "$work/unguarded-allowed.out"
check "saying what is missing" grep -q 'not applied: the session opened in guardd-linux' "$work/unguarded-allowed.err"

echo "== 14. An account without sudo: the session made by guardd-linux"
# guardd-linux starts only the guard-session beside its own program, in a
# folder of root's, so both are copied into one; it runs in enforce mode,
# with its account socket, and the account has no sudo rule.
bin2="$work/bin"
mkdir "$bin2"
chmod 755 "$bin2"
install -m 0755 -o root -g root "$guardd" "$bin2/guardd-linux"
install -m 0755 -o root -g root "$bin" "$bin2/guard-session"
gs="$bin2/guard-session"
nosudo=guard-nosudo
userdel -r "$nosudo" > /dev/null 2>&1
useradd -m -s /bin/sh "$nosudo" || exit 2
made_account=yes
nuid=$(id -u "$nosudo")
ngid=$(id -g "$nosudo")
nhome=$(getent passwd "$nosudo" | cut -d: -f6)
mkdir -p "$nhome/.aws"
echo 'decoy, not a credential' > "$nhome/.aws/credentials"
chown -R "$nosudo:$nosudo" "$nhome/.aws"
check "the account $nosudo may not use sudo" not sh -c "sudo -n -l -U $nosudo 2> /dev/null | grep -q 'may run the following'"
as_nosudo() { setpriv --reuid="$nuid" --regid="$ngid" --init-groups env HOME="$nhome" "$@"; }
# The account socket answers only the accounts
# its service names. This one names the two accounts the cases below use; a
# build without --account-allow answers every account, so it is given none.
allow=""
if "$bin2/guardd-linux" --help 2>&1 | grep -q -- '--account-allow'; then
	allow="--account-allow $nosudo --account-allow $account"
fi
# start_guardd2 [ALLOW]: with the accounts above named, or with ALLOW's;
# with inode marks unless g2marks names others.
g2marks=inodes
start_guardd2() {
	# shellcheck disable=SC2086
	"$bin2/guardd-linux" --enforce --marks "$g2marks" --default-roots --run session-check-account $outside_off \
		--account-socket /run/guard-linux-account/account.sock ${1-$allow} >> "$work/guardd2.log" 2>&1 &
	guardd2=$!
	started="$started $guardd2"
	before=$(grep -c 'account socket at' "$work/guardd2.log" 2> /dev/null)
	i=0
	while [ $i -lt 500 ] && [ "$(grep -c 'account socket at' "$work/guardd2.log")" = "$before" ]; do
		sleep 0.02
		i=$((i + 1))
	done
}
: > "$work/guardd2.log"
# A folder the account may search: guardd-linux refuses a step whose
# working folder the account cannot, as this check's own may be to it.
cd "$work/open" || exit 2
start_guardd2
check "guardd-linux offers its account socket" grep -q 'account socket at /run/guard-linux-account/account.sock' "$work/guardd2.log"
check "in a folder of root's any account may enter, the socket any account's to reach" \
	[ "$(stat -c '%U %a' /run/guard-linux-account) $(stat -c '%U %a' /run/guard-linux-account/account.sock)" = "root 755 root 666" ]
# The daemon's own out-of-memory adjustment, which a step must not take.
echo -500 > "/proc/$guardd2/oom_score_adj"
# The unified hierarchy's line alone: Guard's own hierarchy, once made, adds
# a line to every process's file.
as_nosudo sh -c 'cat /proc/self/oom_score_adj; ulimit -n; grep -e ^0:: /proc/self/cgroup' > "$work/nosudo-plain.out" 2>&1

# The step, confined, as the account alone, from its own working folder.
(cd "$work/open" && DEPLOY_TOKEN="$value" SERVICE_CONN="$value" as_nosudo "$gs" --secret SERVICE_CONN -- sh -c '
	echo "uid: $(id -u)"
	echo "gid: $(id -g)"
	echo "groups: $(id -G)"
	echo "first process: $(cat /proc/1/comm)"
	grep NoNewPrivs /proc/self/status
	echo "cwd: $(pwd)"
	if sudo -n true 2> /dev/null; then echo "sudo: allowed"; else echo "sudo: refused"; fi
	echo "oom: $(cat /proc/self/oom_score_adj)"
	echo "files: $(ulimit -n)"
	echo "cgroup: $(grep -e ^0:: /proc/self/cgroup)"
	env
') > "$work/account.out" 2> "$work/account.err"
code=$?
shows stderr "$work/account.err"
grep -v -E '^[A-Za-z_][A-Za-z0-9_]*=' "$work/account.out" | sed 's/^/  session: /'
check "the step ran through guardd-linux, status $code" [ "$code" = 0 ]
check "as the account, uid $nuid" grep -qx "uid: $nuid" "$work/account.out"
check "with its primary group, gid $ngid" grep -qx "gid: $ngid" "$work/account.out"
check "holding only that group" grep -qx "groups: $ngid" "$work/account.out"
check "in a PID namespace of its own, guard-session its first process" grep -qx 'first process: guard-session' "$work/account.out"
check "with no_new_privs" grep -qx 'NoNewPrivs:	1' "$work/account.out"
check "in the working folder of the account's process" grep -qx "cwd: $work/open" "$work/account.out"
check "sudo refused in it" grep -qx 'sudo: refused' "$work/account.out"
check "with the account's out-of-memory adjustment, not guardd-linux's -500" grep -qx "oom: $(sed -n 1p "$work/nosudo-plain.out")" "$work/account.out"
check "with the account's limit on open files, not guardd-linux's" grep -qx "files: $(sed -n 2p "$work/nosudo-plain.out")" "$work/account.out"
check "in the account's cgroup" grep -qx "cgroup: $(sed -n 3p "$work/nosudo-plain.out")" "$work/account.out"
for name in DEPLOY_TOKEN SERVICE_CONN; do
	check "$name is not in the step's environment" not grep -q "^$name=" "$work/account.out"
done
check "no stand-in value is in it" not holds_value "$work/account.out"
check "sudo was never asked, as the socket is asked first" not grep -q 'sudo' "$work/account.err"
check "guardd-linux made it for uid $nuid gid $ngid" grep -q "account: made a CI job's step for uid $nuid gid $ngid" "$work/guardd2.log"
check "and opened its session through the control socket" grep -q "control: opened a CI job's step" "$work/guardd2.log"

# The step's standard input, output and error are the account's own.
printf 'from stdin\n' | as_nosudo "$gs" -- sh -c 'read -r l; echo "read: $l"; echo "to stderr" >&2' \
	> "$work/account-io.out" 2> "$work/account-io.err"
code=$?
check "standard input reached the step, status $code" grep -qx 'read: from stdin' "$work/account-io.out"
check "standard error stayed apart from standard output" grep -qx 'to stderr' "$work/account-io.err"
as_nosudo "$gs" -- sh -c 'exit 37' 2> /dev/null
code=$?
check "a step's exit 37 comes back as $code" [ "$code" = 37 ]
as_nosudo "$gs" -- /no/such/program 2> "$work/account-127.err"
code=$?
check "a command not found comes back as $code, with guard-session's line" sh -c "[ $code = 127 ] && grep -q '^guard-session: not run:' '$work/account-127.err'"

# A refusal: the account's decoy credential, read from the step.
as_nosudo "$gs" --on-block fail -- sh -c 'cat "$HOME/.aws/credentials" > /dev/null 2>&1; exit 0' \
	> "$work/account-refused.out" 2> "$work/account-refused.err"
code=$?
shows stderr "$work/account-refused.err"
check "the step's read of a credential is refused and told as a workflow command" \
	grep -q "^::error title=Guard refused this step under R-.*$nhome/.aws/credentials" "$work/account-refused.out"
check "and with --on-block fail the step fails, status $code" [ "$code" = 125 ]
# --on-block is fail by default, as the action's.
as_nosudo "$gs" -- sh -c 'cat "$HOME/.aws/credentials" > /dev/null 2>&1; exit 0' \
	> "$work/account-default.out" 2> "$work/account-default.err"
code=$?
shows stderr "$work/account-default.err"
check "with no --on-block, a step that succeeded but was refused fails too, status $code" \
	sh -c "[ $code = 125 ] && grep -q 'and on-block is fail' '$work/account-default.err'"

# An agent started from a CI step is refused
# unless the workflow allows it. The stand-in agent is dash, where
# --default-roots names Claude Code's native binary in any home. An exec is
# seen only with the file system marked, so guardd-linux is started again
# so for these cases alone.
agent="$nhome/.local/share/claude/versions/0.0.0-stand-in"
mkdir -p "${agent%/*}"
cp /bin/dash "$agent"
chown -R "$nosudo:$nosudo" "$nhome/.local"
kill -TERM "$guardd2" 2> /dev/null
wait "$guardd2" 2> /dev/null
g2marks=filesystem
start_guardd2
as_nosudo "$gs" -- sh -c '"$1" -c "echo agent ran"' sh "$agent" > "$work/agent-refused.out" 2> "$work/agent-refused.err"
code=$?
shows stderr "$work/agent-refused.err"
check "an agent started from a step is refused, status $code" sh -c "[ $code != 0 ] && ! grep -qx 'agent ran' '$work/agent-refused.out'"
check "and told under R-012, saying how to allow it" grep -q "^::error title=Guard refused this step under R-012::.*allow-agents" "$work/agent-refused.out"
as_nosudo "$gs" --allow-agents -- sh -c '"$1" -c "echo agent ran"' sh "$agent" > "$work/agent-allowed.out" 2> "$work/agent-allowed.err"
code=$?
shows stderr "$work/agent-allowed.err"
check "with --allow-agents, the same step starts it, status $code" sh -c "[ $code = 0 ] && grep -qx 'agent ran' '$work/agent-allowed.out'"
check "guardd-linux opened that session allowing agents" grep -q "control: opened a CI job's step .* allowing agents" "$work/guardd2.log"
kill -TERM "$guardd2" 2> /dev/null
wait "$guardd2" 2> /dev/null
g2marks=inodes
start_guardd2

# In enforce mode a declaration in GITHUB_ARTIFACTS
# of a file in a closed folder is refused, absolute, relative to
# GITHUB_WORKSPACE or with file://, and named by its line alone; a link
# leading out of the declaration's folder is not followed.
art="$work/art"
mkdir -p "$art/closed" "$art/ws/dist"
echo 'decoy, not a credential' > "$art/closed/token"
echo built > "$art/ws/dist/app.tar"
ln -s "$art/closed/token" "$art/ws/dist/link-out"
ln -s app.tar "$art/ws/dist/link-in"
: > "$art/artifacts"
chown -R "$nosudo:$nosudo" "$art"
digest=$(printf '%064d' 7)
as_nosudo env GITHUB_WORKSPACE="$art/ws" GITHUB_ARTIFACTS="$art/artifacts" "$gs" --closed "$art/closed" -- sh -c '
	{
		echo dist/app.tar
		echo "$1/closed/token"
		echo ../closed/token
		echo "file://$1/closed/token"
		echo dist/link-out
		echo dist/link-in
		echo "ghcr.io/stand-in/app@sha256:$2"
	} >> "$GITHUB_ARTIFACTS"' sh "$art" "$digest" > "$work/artifacts-closed.out" 2> "$work/artifacts-closed.err"
code=$?
shows stderr "$work/artifacts-closed.err"
check "a step declaring files in a closed folder ends 125, status $code" [ "$code" = 125 ]
for n in 2 3 4; do
	check "GITHUB_ARTIFACTS line $n, a file in a closed folder, is refused by its number" \
		grep -q "not forwarded: GITHUB_ARTIFACTS line $n\b.*closed" "$work/artifacts-closed.err"
done
check "line 5, a link leading out of its folder, is refused, saying it is not followed" \
	grep -q "not forwarded: GITHUB_ARTIFACTS line 5\b.*not follow" "$work/artifacts-closed.err"
check "no line names a declared path" not grep -q -e 'closed/token' -e 'link-out' "$work/artifacts-closed.err"
check "the real GITHUB_ARTIFACTS holds the three let through" \
	[ "$(cat "$art/artifacts")" = "$(printf 'dist/app.tar\ndist/link-in\nghcr.io/stand-in/app@sha256:%s' "$digest")" ]

# Paths a step names are opened as the account: a file of mode 644 in a
# folder of mode 700, root's, is not kept readable below a hidden folder.
mkdir "$work/private"
echo 'root-only-decoy' > "$work/private/f"
chmod 700 "$work/private"
chmod 644 "$work/private/f"
as_nosudo "$gs" --closed "$work/private" --readable "$work/private/f" -- sh -c 'cat "$1"' sh "$work/private/f" \
	> "$work/account-private.out" 2> "$work/account-private.err"
shows stderr "$work/account-private.err"
check "a file below a folder the account cannot search is not kept readable" \
	grep -q "not kept readable: $work/private/f, as the job's account could not open it: Permission denied" "$work/account-private.err"
check "and the step cannot read it" not grep -q root-only-decoy "$work/account-private.out"

# The job's command files, forwarded as the account.
reset_runner
chown -R "$nuid:$ngid" "$runner"
files setpriv --reuid="$nuid" --regid="$ngid" --init-groups "$gs" -- sh -c 'echo FROM_ACCOUNT=1 >> "$GITHUB_ENV"' > /dev/null 2> "$work/account-files.err"
check "an entry the step set reached the real GITHUB_ENV" [ "$(cat "$runner/env")" = FROM_ACCOUNT=1 ]

# Signals the account's process gets reach the command's handler, as on the
# sudo route, and nothing of the step is left.
for sig in TERM INT HUP; do
	mark=$((mark + 1))
	rm -f "$work/acct/ready" "$work/acct/handled"
	chown "$nuid:$ngid" "$work/acct"
	env --default-signal setpriv --reuid="$nuid" --regid="$ngid" --init-groups "$gs" -- sh -c '
		trap "echo handled $1 > \"$2/handled\"; exit 3" "$1"
		sleep "$3" &
		touch "$2/ready"
		wait
	' sh "$sig" "$work/acct" "$mark" < /dev/null > /dev/null 2> "$work/account-sig-$sig.err" &
	s=$!
	started="$started $s"
	wait_for "$work/acct/ready"
	found=$(pgrep -x -f "sleep $mark")
	started="$started $found"
	kill -"$sig" "$s"
	wait "$s"
	code=$?
	after=$(pgrep -x -f "sleep $mark" | wc -l)
	check "SIG$sig sent to the account's guard-session reached the command's handler" grep -qx "handled $sig" "$work/acct/handled"
	check "and its status came back, $code" [ "$code" = 3 ]
	check "and nothing of that step is left, $after found" [ "$after" = 0 ]
done

# The account's process killed outright: guardd-linux ends the step, and
# nothing of it is left, guardd-linux's guard-session included.
mark=$((mark + 1))
rm -f "$work/acct/ready"
# Not through the function, so that $! is the account's guard-session.
setpriv --reuid="$nuid" --regid="$ngid" --init-groups "$gs" -- sh -c 'sleep "$2" & touch "$1/ready"; wait' sh "$work/acct" "$mark" \
	< /dev/null > /dev/null 2> /dev/null &
s=$!
started="$started $s"
wait_for "$work/acct/ready"
found=$(pgrep -x -f "sleep $mark")
root_gs=$(pgrep -u 0 -f -- "--from-guardd $nuid:$ngid" | head -n 1)
started="$started $found $root_gs"
during=$(echo $found | wc -w)
kill -KILL "$s"
wait "$s" 2> /dev/null
sleep 1
after=$(pgrep -x -f "sleep $mark" | wc -l)
check "while the account's process runs the step runs, $during found, made by root's guard-session $root_gs" sh -c "[ $during = 1 ] && [ -n '$root_gs' ]"
check "once the account's process is killed the step is gone, $after found" [ "$after" = 0 ]
check "and so is root's guard-session" gone "$root_gs"
check "guardd-linux said it ended the step" grep -q "account: the step of uid $nuid.*was ended: the asking process ended or closed its connection" "$work/guardd2.log"

# Requests made by hand: what a peer sends cannot name another account,
# carry other descriptors, or come from a sandbox or a session.
cat > "$work/ask_account.py" << 'ASK'
import os, socket, sys
def request(lines):
    return ("\n".join(lines) + "\ngo\n").encode()
def run(args):
    return request(["run"] + ["arg " + a.encode().hex() for a in args])
kind, rest = sys.argv[1], sys.argv[2:]
s = socket.socket(socket.AF_UNIX)
s.connect("/run/guard-linux-account/account.sock")
fds = [0, 1, 2, os.open(".", os.O_PATH | os.O_DIRECTORY)]
if kind == "job":
    body, fds = request(["job " + rest[0]]), []
elif kind == "run":
    body = run(rest)
elif kind == "run-fds":
    body = run(rest[1:])
    fds = [0, 1, 2, fds[3]] + [0] * (int(rest[0]) - 4) if int(rest[0]) >= 4 else fds[: int(rest[0])]
elif kind == "run-file-cwd":
    body, fds = run(rest), [0, 1, 2, os.open("/etc/hostname", os.O_RDONLY)]
elif kind in ("run-leave", "run-garbage", "run-handoff"):
    body = run(rest)
elif kind == "run-cwd":
    body, fds = run(rest[1:]), [0, 1, 2, os.open(rest[0], os.O_PATH | os.O_DIRECTORY)]
# A peer refused by its account may be answered and closed before all of it is
# sent; the answer is there to read, and is what the case judges.
try:
    socket.send_fds(s, [body[:1]], fds) if fds else s.sendall(body[:1])
    s.sendall(body[1:])
except (BrokenPipeError, ConnectionResetError):
    pass
if kind == "run-cwd":
    # Every line of the reply; the last is the step's status.
    reply = b""
    while True:
        part = s.recv(4096)
        if not part:
            break
        reply += part
    print(reply.decode(errors="replace").strip().split("\n")[-1])
    sys.exit(0)
reply = s.recv(4096).decode(errors="replace")
first = reply.split("\n")[0]
if kind == "run-garbage" and first == "started":
    s.sendall(b"signal KILL\n")
    print(s.recv(4096).decode(errors="replace").split("\n")[0] or "closed")
    sys.exit(0)
if kind == "run-leave" and first == "started":
    sys.stdout.write("started\n")
    sys.stdout.flush()
    os._exit(0)
if kind == "run-handoff" and first == "started":
    # The connection goes on in a child; the peer that asked ends.
    if os.fork() == 0:
        import time
        time.sleep(30)
        os._exit(0)
    sys.stdout.write("started\n")
    sys.stdout.flush()
    os._exit(0)
print(first)
ASK
cat > "$work/flood.py" << 'FLOOD'
import socket, sys, time
# Opens N connections to the account socket and sends each a byte every
# 150 ms for S seconds, never a whole request.
n, seconds = int(sys.argv[1]), float(sys.argv[2])
conns = []
for _ in range(n):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.setblocking(False)
        s.connect("/run/guard-linux-account/account.sock")
        conns.append(s)
    except OSError:
        pass
end = time.time() + seconds
while time.time() < end:
    for s in conns:
        try:
            s.send(b"x")
        except OSError:
            pass
    time.sleep(0.15)
FLOOD
chmod 0644 "$work/flood.py"
chmod 0644 "$work/ask_account.py"
ask() { python3 "$work/ask_account.py" "$@" 2>&1; }
check_said() {
	want=$1
	desc=$2
	shift 2
	got=$("$@" 2>&1 | head -n 1)
	if printf '%s\n' "$got" | grep -q -F -- "$want"; then pass "$desc: $got"; else fail "$desc: $got"; fi
}
check_said "error the request names an account" "a request naming --user root is refused" as_nosudo python3 "$work/ask_account.py" run --user root -- id -u
check_said "error the request names an account" "a request naming --from-guardd 0:0 is refused" as_nosudo python3 "$work/ask_account.py" run --from-guardd 0:0 -- id -u
check_said "error the request asks for --allow-missing" "a request asking for --allow-missing is refused" as_nosudo python3 "$work/ask_account.py" run --allow-missing -- true
check_said "error root's user or group asks at the control socket or through sudo" "root at the account socket is refused" ask job start
check_said "error root's user or group asks" "an account running in root's group is refused" \
	setpriv --reuid="$nuid" --regid=0 --clear-groups python3 "$work/ask_account.py" job start
check_said "has no_new_privs set" "a peer with no_new_privs, as a sandbox's processes have, is refused" \
	setpriv --reuid="$nuid" --regid="$ngid" --init-groups --no-new-privs python3 "$work/ask_account.py" job start
check_said "not in guardd-linux's own pid namespace" "a peer in a PID namespace of its own is refused" \
	unshare --pid --fork setpriv --reuid="$nuid" --regid="$ngid" --init-groups python3 "$work/ask_account.py" job start
check_said "not in guardd-linux's own mnt namespace" "a peer in a mount namespace of its own is refused" \
	unshare --mount setpriv --reuid="$nuid" --regid="$ngid" --init-groups python3 "$work/ask_account.py" job start
check_said "more than 4 descriptors" "a request with five descriptors is refused" as_nosudo python3 "$work/ask_account.py" run-fds 5 -- true
check_said "a step carries 4 descriptors" "a request with three is refused" as_nosudo python3 "$work/ask_account.py" run-fds 3 -- true
check_said "the working folder passed is not a folder" "a working folder that is a file is refused" as_nosudo python3 "$work/ask_account.py" run-file-cwd -- true
check_said "closed" "a peer that sends a line that is not a signal has its step ended" as_nosudo python3 "$work/ask_account.py" run-garbage -- sleep 30
mark=$((mark + 1))
check_said "started" "a peer that leaves once its step started" as_nosudo python3 "$work/ask_account.py" run-leave -- sleep "$mark"
sleep 1
check "and its step is ended, nothing left" [ "$(pgrep -x -f "sleep $mark" | wc -l)" = 0 ]
# From inside a session: a guard-session started in a step has its
# session refused by guardd-linux and is not run.
as_nosudo "$gs" -- "$gs" -- sh -c 'echo inner ran' > "$work/account-inner.out" 2> "$work/account-inner.err"
code=$?
shows stderr "$work/account-inner.err"
check "guard-session inside a step is refused by guardd-linux, status $code" [ "$code" = 125 ]
check "and its command did not run" not grep -q 'inner ran' "$work/account-inner.out"
check "it said guardd-linux refused it" grep -q 'guardd-linux did not make the session: guardd-linux refused: the asking process' "$work/account-inner.err"

# An account's process that ignores SIGCHLD still
# has its step's status back.
setpriv --reuid="$nuid" --regid="$ngid" --init-groups python3 -c "$IGNORE_CHLD" "$gs" -- sh -c 'exit 37' 2> "$work/account-chld.err"
code=$?
shows stderr "$work/account-chld.err"
check "SR-5: through the account socket, from a process that ignores SIGCHLD, a step's exit 37 comes back as $code" [ "$code" = 37 ]
# The same with the asking process itself ignoring SIGCHLD as it asks, so
# that guardd-linux finds it in the asker's own SigIgn.
as_nosudo /usr/bin/python3 -c "$IGNORE_CHLD" /usr/bin/python3 "$work/ask_account.py" run-cwd "$work/open" -- sh -c 'exit 37' > "$work/account-chld-asker.out" 2>&1
shows step "$work/account-chld-asker.out"
check "an asker that itself ignores SIGCHLD has its step's exit 37 back" grep -qx 'status 37' "$work/account-chld-asker.out"

# The step ends when the process that asked ends,
# even if it handed its connection on first.
mark=$((mark + 1))
as_nosudo python3 "$work/ask_account.py" run-handoff -- sleep "$mark" > "$work/account-handoff.out" 2>&1
started="$started $(pgrep -f 'ask_account.py run-handoff')"
sleep 1
after=$(pgrep -x -f "sleep $mark" | wc -l)
shows step "$work/account-handoff.out"
check "SR-9: the step was started" grep -qx started "$work/account-handoff.out"
check "SR-9: a peer that handed its connection on and ended has its step ended, $after left" [ "$after" = 0 ]
pkill -KILL -f 'ask_account.py run-handoff' 2> /dev/null

# A working folder the account cannot search is
# not entered for its step.
as_nosudo python3 "$work/ask_account.py" run-cwd /root -- sh -c 'echo ran; pwd' > "$work/account-cwd.out" 2>&1
shows step "$work/account-cwd.out"
check "SR-11: a working folder the account cannot search: the step ends 125" grep -qx 'status 125' "$work/account-cwd.out"
check "and the command did not run there" not grep -qx ran "$work/account-cwd.out"

# Connections that trickle, from inside a step,
# hold neither the socket's accept loop nor another account's requests.
mark=$((mark + 1))
as_nosudo "$gs" -- python3 "$work/flood.py" 24 8 > /dev/null 2>&1 &
flood=$!
started="$started $flood"
sleep 1.5
t0=$(date +%s%N)
as_account env RUNNER_NAME=flood-check GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 GITHUB_JOB=flood "$gs" --job-started > /dev/null 2> "$work/account-flood.err"
code=$?
took=$((($(date +%s%N) - t0) / 1000000))
shows stderr "$work/account-flood.err"
check "SR-2: while one account's step floods the socket, another account is answered, status $code, in $took ms" sh -c "[ $code = 0 ] && [ $took -lt 2000 ]"
as_account env RUNNER_NAME=flood-check GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 GITHUB_JOB=flood "$gs" --job-completed > /dev/null 2>&1
kill -KILL "$flood" 2> /dev/null
wait "$flood" 2> /dev/null
pkill -KILL -f "$work/flood.py" 2> /dev/null

# The runner's hooks: the job's record, which a restart of guardd-linux
# loses, so that the completed hook then fails.
as_nosudo "$gs" --job-started > /dev/null 2> "$work/job-started.err"
code=$?
check "the job-started hook opened the record, status $code" sh -c "[ $code = 0 ] && grep -q 'opened this job' '$work/job-started.err'"
as_nosudo "$gs" -- sh -c 'cat "$HOME/.aws/credentials" > /dev/null 2>&1; exit 0' > /dev/null 2>&1
as_nosudo "$gs" --job-completed > "$work/job-completed.out" 2> "$work/job-completed.err"
code=$?
check "the job-completed hook told the refusal as a workflow command" grep -q "^::error title=Guard refused this job under R-.*$nhome/.aws/credentials" "$work/job-completed.out"
check "and failed in enforce mode, status $code" [ "$code" = 1 ]
# A record is a runner's job's, by RUNNER_NAME and
# the job's run, attempt and name, which the hooks get as default variables.
hook() { as_nosudo env RUNNER_NAME="$1" GITHUB_RUN_ID="$2" GITHUB_RUN_ATTEMPT=1 GITHUB_JOB=build "$gs" "$3"; }
refuse_once() { as_nosudo "$gs" -- sh -c 'cat "$HOME/.aws/credentials" > /dev/null 2>&1; exit 0' > /dev/null 2>&1; }
hook r1 100 --job-started > /dev/null 2>&1
hook r2 200 --job-started > /dev/null 2> "$work/job-r2.err"
check "SR-4: a second runner of the same account opens a record of its own" not grep -q 'replaced' "$work/job-r2.err"
hook r1 100 --job-completed > /dev/null 2>&1
hook r2 200 --job-completed > /dev/null 2> "$work/job-r2-end.err"
code=$?
check "SR-4: and each runner's job ends its own record, status $code" [ "$code" = 0 ]
hook r1 101 --job-started > /dev/null 2>&1
refuse_once
hook r1 101 --job-started > /dev/null 2>&1
hook r1 101 --job-completed > "$work/job-again.out" 2> "$work/job-again.err"
code=$?
shows stderr "$work/job-again.err"
check "SR-4: a record opened again during its job keeps what was refused before" grep -q "^::error title=Guard refused this job under R-" "$work/job-again.out"
check "SR-4: and the completed hook fails, saying so, status $code" sh -c "[ $code = 1 ] && grep -q 'ended or opened again during the job' '$work/job-again.err'"
hook r1 102 --job-started > /dev/null 2>&1
refuse_once
hook r1 102 --job-completed > /dev/null 2>&1
hook r1 102 --job-started > /dev/null 2>&1
hook r1 102 --job-completed > /dev/null 2> "$work/job-reset.err"
code=$?
shows stderr "$work/job-reset.err"
check "SR-4: a record ended and opened again during its job fails the completed hook, status $code" sh -c "[ $code = 1 ] && grep -q 'ended or opened again during the job' '$work/job-reset.err'"
hook r1 103 --job-started > /dev/null 2>&1
hook r1 104 --job-started > /dev/null 2> "$work/job-stale.err"
hook r1 104 --job-completed > /dev/null 2>&1
code=$?
check "SR-4: an earlier job's record left open is ended by the next job's start, which then passes, status $code" sh -c "[ $code = 0 ] && grep -q 'earlier job' '$work/job-stale.err'"
as_nosudo "$gs" --job-started > /dev/null 2>&1
kill -KILL "$guardd2"
wait "$guardd2" 2> /dev/null
as_nosudo "$gs" --job-completed > /dev/null 2> "$work/job-gone.err"
code=$?
check "with guardd-linux gone, the completed hook fails, status $code" [ "$code" = 125 ]
as_nosudo "$gs" -- sh -c 'echo ran' > "$work/account-unguarded.out" 2> "$work/account-unguarded.err"
code=$?
shows stderr "$work/account-unguarded.err"
check "and a step is refused, status $code" [ "$code" = 125 ]
check "and not run" not grep -q ran "$work/account-unguarded.out"
check "saying guardd-linux does not answer at its account socket" grep -q 'guardd-linux did not make the session: guardd-linux does not answer at /run/guard-linux-account/account.sock' "$work/account-unguarded.err"
start_guardd2
as_nosudo "$gs" --job-completed > /dev/null 2> "$work/job-restarted.err"
code=$?
check "after a restart, the record is gone and the completed hook fails, status $code" sh -c "[ $code = 125 ] && grep -q 'has no record of this job' '$work/job-restarted.err'"
# The account socket answers only the accounts the
# service names, and no account when it names none. nobody is not named.
(cd "$work/open" && setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/nonexistent "$gs" -- sh -c 'echo ran') \
	> "$work/unnamed.out" 2> "$work/unnamed.err"
code=$?
shows stderr "$work/unnamed.err"
check "an account the service does not name is refused at the account socket, status $code" \
	sh -c "[ $code = 125 ] && grep -q 'guardd-linux refused: .*not one this service names' '$work/unnamed.err'"
check "and its step is not run" not grep -q ran "$work/unnamed.out"
check "guardd-linux's refusal names the account" grep -q 'account: refused uid 65534 (nobody)' "$work/guardd2.log"
kill -TERM "$guardd2" 2> /dev/null
wait "$guardd2" 2> /dev/null
start_guardd2 ""
check "with no account named, guardd-linux says its account socket answers none" grep -q 'answers no account' "$work/guardd2.log"
as_nosudo "$gs" -- sh -c 'echo ran' > "$work/none-named.out" 2> "$work/none-named.err"
code=$?
shows stderr "$work/none-named.err"
check "and $nosudo, named before, is refused too, status $code" \
	sh -c "[ $code = 125 ] && grep -q 'guardd-linux refused: .*not one this service names' '$work/none-named.err'"
check "and its step is not run" not grep -q ran "$work/none-named.out"
kill -TERM "$guardd2" 2> /dev/null
wait "$guardd2" 2> /dev/null

# What its daemons made in /run and leave at their stop: the control socket
# and the steps kept beside it, and the account socket, each by name, their
# folders once empty, so that the next check finds none of them. And, as
# daemon-check.sh's cleanup does, their record of held files (R-013) and
# its folder once empty, which each daemon makes at its start whether or not
# it holds anything.
if ! pgrep -x guardd-linux > /dev/null; then
	rm -f /run/guard-linux/control.sock /run/guard-linux/steps /run/guard-linux/steps.new \
		/run/guard-linux/located /run/guard-linux/located.new /run/guard-linux/refreshed /run/guard-linux/refreshed.new \
		/run/guard-linux-account/account.sock
	rmdir /run/guard-linux /run/guard-linux-account 2> /dev/null
	rm -f /var/lib/guard-linux/held /var/lib/guard-linux/held.new /var/lib/guard-linux/held.failed
	rmdir /var/lib/guard-linux 2> /dev/null
fi

echo "== 15. No output holds a value"
n=0
for f in "$work"/*.out "$work"/*.err; do
	case $f in *-plain.out) continue ;; esac
	if holds_value "$f"; then n=$((n + 1)); fi
done
check "no session's output and no guard-session message holds a stand-in's value, $n files" [ "$n" = 0 ]

echo "== result: $fails failed"
[ "$fails" = 0 ]
