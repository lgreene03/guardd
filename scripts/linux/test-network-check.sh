#!/bin/sh
# Host test of the cases of scripts/linux/network-check.sh that count
# what a session sends, amounts_cases, and of those that say what kind of
# service an address is, name_kinds_cases and port_kinds_cases. Runs on the
# host, with no VM and no root, and starts no guardd-linux: the functions and
# the helpers they use are
# taken from the check as they are written, its sessions are stand-ins that
# write the lines guardd-linux would, and each way guardd-linux could be wrong
# must fail a case. The words it looks for are held to the product's source,
# and network-check.py's two ends of a send are run over loopback.
#
# Usage: sh scripts/linux/test-network-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/network-check.sh
fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

W=$(mktemp -d "${TMPDIR:-/tmp}/tnc.XXXXXX") || exit 1
case $W in /*) ;; *) echo "test-network-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
sinks=""
cleanup() {
	for p in $sinks; do kill "$p" 2> /dev/null; done
	for f in cases.sh guardd.log sink.log send.out; do rm -f "$W/$f"; done
	rmdir "$W"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

sh -n "$script" && pass "sh -n network-check.sh" || fail "sh -n network-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n network-check.sh" || fail "dash -n network-check.sh"
fi

# The check's own functions.
{
	for f in lines_with wait_logged judge_rc amounts_cases kind_told port_kinds_cases name_kinds_cases; do sed -n "/^$f() {\$/,/^}\$/p" "$script"; done
} > "$W/cases.sh"
for f in lines_with wait_logged judge_rc amounts_cases kind_told port_kinds_cases name_kinds_cases; do
	grep -q "^$f() {" "$W/cases.sh" || fail "network-check.sh has no $f this test can take"
done
# shellcheck disable=SC1091
. "$W/cases.sh"
# shellcheck disable=SC2016
[ "$(grep -c 'S "$NET send' "$W/cases.sh")" = "$(grep -c 'S "$NET send.*; exit \\$?")$' "$W/cases.sh")" ] && pass "no agent's command is run in the agent's own place" || fail "an agent's command may be run in the agent's own place"
grep -q '^amounts_cases$' "$script" && pass "the check runs them" || fail "network-check.sh never runs amounts_cases"

# A send that worked, and what guardd-linux would say of it: told SESSION
# PLACE COUNT AMOUNT.
NET=true
told() { printf 'guardd-linux: told of what pid 7 (/usr/bin/python3.12), in a session started by %s (7.1), sent to tcp:%s, under R-023: %s comes to %s\n' "$1" "$2" "$3" "$4" >> "$W/guardd.log"; }
script_told() { told "a package's install script" "$1" "all its session has sent, the last of it there," "$2"; }
agent_told() { told "Claude Code" "$1" "what its session has sent there, a place on none of its lists," "$2"; }
R() {
	case $1 in
	*8451*) [ "$wrong" = none_told ] || script_told 203.0.113.11:8451 "$amount" ;;
	*8452*) [ "$wrong" = reset_missed ] || script_told 203.0.113.11:8452 "$amount" ;;
	*8453*) [ "$wrong" != small_told ] || script_told 203.0.113.11:8453 "10 KB" ;;
	esac
	echo "done: sent"
	[ "$wrong" != refused ]
}
S() {
	case $1 in
	*8455*)
		[ "$wrong" = agent_missed ] || agent_told 203.0.113.66:8455 "12 MB"
		[ "$wrong" != twice ] || agent_told 203.0.113.66:8455 "12 MB"
		;;
	*8453*) [ "$wrong" != small_agent_told ] || agent_told 203.0.113.66:8453 "3.1 MB" ;;
	*8454*) [ "$wrong" != peer_misread ] || agent_told 0.0.0.0:0 "12 MB" ;;
	esac
}
O() {
	[ "$wrong" != developer_told ] || agent_told 203.0.113.66:8454 "3.1 MB"
	[ "$wrong" != developer_recorded ] || echo "guardd-linux: told of the connection of pid 9 to tcp:203.0.113.66:8454" >> "$W/guardd.log"
}
settled() { :; }
sleep() { :; }
ok() { good=$((good + 1)); }
bad() { broken=$((broken + 1)); }
run() {
	wrong=$1
	amount="3.1 MB"
	[ "$wrong" != other_amount ] || amount="6.2 MB"
	: > "$W/guardd.log"
	[ "$wrong" != lost ] || echo "guardd-linux: the network layer could not count what some of a session's connections sent" >> "$W/guardd.log"
	good=0
	broken=0
	amounts_cases
}
run right
if [ "$broken" = 0 ] && [ "$good" = 14 ]; then pass "the 14 cases pass where guardd-linux is right"; else fail "where guardd-linux is right: $good passed, $broken failed"; fi
for w in none_told reset_missed small_told refused agent_missed twice small_agent_told peer_misread developer_told developer_recorded other_amount lost; do
	run "$w"
	if [ "$broken" -gt 0 ]; then pass "$w fails a case"; else fail "$w fails no case"; fi
done

# The kinds of service: what guardd-linux would say of each connection.
beyond="a destination beyond this machine that is on none of the session's lists"
at() { # PLACE KIND: the told line of PLACE, KIND empty for none.
	act="connection"
	case $1 in udp:*) act="send" ;; esac
	printf "guardd-linux: told of the %s of pid 7 to %s, under R-023: %s%s. It was let through\n" "$act" "$1" "$beyond" "${2:+, at $2}" >> "$W/guardd.log"
}
S() {
	case $1 in
	*" 5901;"*) [ "$wrong" = no_kind ] || at tcp:203.0.113.66:5901 "a screen-sharing port" ;;
	*" 445;"*) at tcp:203.0.113.66:445 "a file-transfer port" ;;
	*"udp 203.0.113.66 69;"*) at udp:203.0.113.66:69 "a file-transfer port" ;;
	*" 203.0.113.66 1883;"*) at tcp:203.0.113.66:1883 "a messaging server's port" ;;
	*" 25;"*) [ "$wrong" = once_ever ] && grep -q ':25,' "$W/guardd.log" || at tcp:203.0.113.66:25 "a mail server's port" ;;
	*" 8456;"*)
		at tcp:203.0.113.66:8456 ""
		[ "$wrong" = own_not_tried ] || echo "error: connect to 127.0.0.1 1883: refused"
		[ "$wrong" != own_told ] || at tcp:127.0.0.1:1883 ""
		;;
	*pastebin.com*) at "tcp:203.0.113.68:443 (pastebin.com)" "a pasted-text site's address" ;;
	*hooks.slack.com*) at "tcp:203.0.113.69:443 (hooks.slack.com)" "a chat or webhook service's address" ;;
	*amazonaws.com*) at "tcp:203.0.113.70:443 (guard-check.s3.eu-west-1.amazonaws.com)" "a file-storage service's address" ;;
	*shared.guard.test*) if [ "$wrong" = older_name ]; then at "tcp:203.0.113.68:443 (shared.guard.test, pastebin.com)" "a pasted-text site's address"; else at "tcp:203.0.113.68:443 (shared.guard.test, pastebin.com)" ""; fi ;;
	esac
}
run_kinds() {
	wrong=$1
	: > "$W/guardd.log"
	case $wrong in
	exfil_untold) ;;
	exfil_kind) at "tcp:203.0.113.66:443 (exfil.guard.test)" "a pasted-text site's address" ;;
	*) at "tcp:203.0.113.66:443 (exfil.guard.test)" "" ;;
	esac
	good=0
	broken=0
	name_kinds_cases
	port_kinds_cases
}
run_kinds right
if [ "$broken" = 0 ] && [ "$good" = 13 ]; then pass "the 13 cases of kinds pass where guardd-linux is right"; else fail "kinds, where guardd-linux is right: $good passed, $broken failed"; fi
for w in no_kind once_ever own_not_tried own_told older_name exfil_untold exfil_kind; do
	run_kinds "$w"
	if [ "$broken" = 1 ]; then pass "$w fails one case"; else fail "$w fails $broken cases, not one"; fi
done
unset -f sleep
for t in "a screen-sharing port" "a file-transfer port" "a mail server's port" "a messaging server's port" "a pasted-text site's address" "a chat or webhook service's address" "a file-storage service's address"; do
	grep -q -F -- "=> \"$t\"" "$root/crates/policy/src/addressed.rs" && grep -q -F -- "$t" "$script" && pass "addressed.rs says: $t" || fail "addressed.rs or the check does not say: $t"
done

# The words, in the product.
for t in "all its session has sent, the last of it there," "what its session has sent there, a place on none of its lists," 'comes to {}'; do
	grep -q -F -- "$t" "$root/crates/policy/src/net.rs" && pass "net.rs says: $t" || fail "net.rs does not say: $t"
done
grep -q -F "a package's install script" "$root/crates/model/src/lib.rs" && pass "the script's kind is named so" || fail "a package's install script is not in model"
grep -q -F 'told of what pid {pid} ({}), in a session started by {} ({}), sent to {}, under {rule}: {}' "$root/crates/linux-client/src/outside/sent.rs" && pass "sent.rs writes that line" || fail "sent.rs writes another line"
grep -q -F "could not count what some of a session's connections sent" "$root/crates/linux-client/src/outside/netrun.rs" && pass "netrun.rs says a loss so" || fail "netrun.rs says a loss in other words"
floor=$(sed -n 's/^network:\([0-9]*\)$/\1/p' "$here/release-check.sh")
[ "${floor:-0}" -ge 215 ] && pass "the release check's floor counts them" || fail "the release check's floor for network is ${floor:-none}"

# network-check.py's two ends, over loopback.
if command -v python3 > /dev/null; then
	port=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
	python3 -I "$here/network-check.py" sink 127.0.0.1 "$port" > "$W/sink.log" 2>&1 &
	sinks=$!
	i=0
	until python3 -I "$here/network-check.py" send 127.0.0.1 "$port" 10240 > "$W/send.out" 2>&1 || [ $i -ge 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	grep -q '^done: sent 10240 bytes' "$W/send.out" && pass "a send is read whole" || fail "send: $(head -n 2 "$W/send.out")"
	for how in "" reset; do
		# shellcheck disable=SC2086
		out=$(python3 -I "$here/network-check.py" send 127.0.0.1 "$port" 3145728 $how 2>&1)
		rc=$?
		[ "$rc" = 0 ] && pass "3 MiB is, then closed${how:+ by a reset}" || fail "send 3 MiB $how: exit $rc: $out"
	done
else
	echo "note: no python3 here, so the send is not run"
fi

echo "test-network-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
