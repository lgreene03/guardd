#!/bin/sh
# Host test of the connections check (scripts/vm/connections-check.sh and
# guest/connections.sh): the syntax of each script; that the floor is the
# count of the cases the guest script makes; that no case names an address
# that may be someone's; the guest's setup and clean steps, run in a folder of
# the test's own; and the driver, with a stand-in tart and ssh, judging by its
# floor. Nothing here starts a VM or runs guardd.
#
# Usage: sh scripts/vm/test-connections-check.sh
set -u
name=test-connections-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/connections-check.sh
guest=$here/guest/connections.sh
export FAKE_RULES="guardd-connections"

syntax "$driver" "$guest"
list() { sed -n "s/^$1=\"\(.*\)\"\$/\1/p" "$guest"; }
count() { printf '%s\n' "$1" | wc -w | tr -d ' '; }
step() { sed -n "/^$1)/,/^	;;/p" "$guest" | grep -c 'pass "[a-z]*: '; }
floor=$(sed -n 's/^FLOOR=//p' "$driver")
want=$(($(count "$(list TOLD)") * 2 + $(count "$(list PLAIN)") + $(step cases) + $(step off) + 2))
[ "$floor" = "$want" ] && pass "the floor, $floor, is the cases a whole run makes" || fail "the floor is $floor, the cases $want"
others=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$guest" | grep -vE '^(203\.0\.113\.|127\.0\.0\.1$)' || true)
[ -z "$others" ] && pass "every address is this machine's or one kept for documents" || fail "addresses that may be someone's: $others"

mkdir "$T/guest"
cp "$here/guest/batch-lib.sh" "$T/guest/"
sed -e "s|^base=.*|base=$T/connections|" "$guest" > "$T/guest/connections.sh"
run() { sh "$T/guest/connections.sh" "$1" > "$T/said" 2>&1; }
run setup && [ -x "$T/connections/agent-sh" ] && pass "setup makes the session" || fail "setup: $(cat "$T/said")"
: > "$T/connections/not-ours"
run clean && fail "clean said it was done with a file left that it did not make" || pass "clean fails where a file it did not make is there"
[ -f "$T/connections/not-ours" ] && pass "and leaves that file" || fail "clean removed a file it did not make"
mv "$T/connections/not-ours" "$T/not-ours"
run clean && [ ! -e "$T/connections" ] && pass "clean, run again, leaves nothing of its own" || fail "clean left: $(find "$T/connections" 2> /dev/null | tr '\n' ' ')"

# How the amounts are sent and read, from the guest's own functions: the bytes
# sent to a listener of the test's own, and the log's lines as guardd writes
# them, one of the amount beside what must not be taken for it.
sed -n '/^sends()/,/^}/p; /^amounts()/p; /^told_once()/p' "$guest" > "$T/amounts.sh"
# shellcheck disable=SC1091 # made above.
. "$T/amounts.sh"
log_since() { cat "$T/log"; }
to() { echo "${sent_to:-203.0.113.21:4446}"; }
perl -MIO::Socket::INET -e 'my ($at, $said) = @ARGV; my $s = IO::Socket::INET->new(Proto => "udp", LocalAddr => "127.0.0.1") or die; open(my $f, ">", "$at.new"); print $f "127.0.0.1:" . $s->sockport; close $f; rename "$at.new", $at; my ($n, $b) = (0); alarm 30; while (1) { my $r = ""; vec($r, fileno($s), 1) = 1; last unless select($r, undef, undef, $n ? 2 : 20); recv($s, $b, 4096, 0); $n += length $b } open($f, ">", $said); print $f $n' "$T/at" "$T/heard" &
heard=$!
until [ -s "$T/at" ] || ! kill -0 "$heard" 2> /dev/null; do sleep 0.1; done
sent_to=$(cat "$T/at")
sh -c "$(sends upload 10240 0)"
wait "$heard"
[ "$(cat "$T/heard")" = 10800 ] && pass "sends sends the bytes asked for, in whole datagrams" || fail "sends 10240 sent $(cat "$T/heard")"
sent_to=
line() { printf '{"schema":1,"event":"%s","target":{"type":"socket","path":"%s","alias_of":null},"agent":%s,"marker":null,"would":"log","sent":"allow","cache":false,"rule":"R-023","latency_us":0,"case":null,"args":%s}\n' "$1" "$2" "$3" "$4"; }
in_a='{"kind":"claude_code"}'
{
	line notify_uipc_connect 203.0.113.21:4446 "$in_a" '["another destination"]'
	line notify_sent 203.0.113.99:4446 "$in_a" '["code","5000000"]'
	line notify_sent 203.0.113.21:4446 null '["code","6000000"]'
	line notify_sent 203.0.113.21:4446 "$in_a" '["place","7000000"]'
} > "$T/log"
[ -z "$(amounts 0 upload code)" ] && pass "no amount is read from another event, place, count or a run in no session" || fail "read as an amount: $(amounts 0 upload code)"
line notify_sent 203.0.113.21:4446 "$in_a" '["code","3145728"]' >> "$T/log"
n=$(amounts 0 upload code)
[ "$n" = 3145728 ] && told_once 2000000 "$n" && ! told_once 3145728 "$n" && pass "an amount is read and judged by its size" || fail "read as '$n'"
line notify_sent 203.0.113.21:4446 "$in_a" '["code","31457280"]' >> "$T/log"
told_once 2000000 "$(amounts 0 upload code)" && fail "two amounts were taken for one" || pass "two are not told once"
told_once 2000000 "" && fail "no amount was taken for one" || pass "nor is none"


# How a kind of service is read, from the reason guardd writes.
sed -n '/^said_at()/p' "$guest" > "$T/said_at.sh"
# shellcheck disable=SC1091 # made above.
. "$T/said_at.sh"
beyond="a destination beyond this machine that is on none of the session's lists"
{
	line notify_uipc_connect 203.0.113.27:587 "$in_a" "[\"$beyond, at a mail server's port\"]"
	line notify_uipc_connect 203.0.113.27:443 "$in_a" "[\"$beyond\"]"
	line notify_uipc_connect 203.0.113.27:5900 "$in_a" "[\"$beyond\"]"
} > "$T/log"
n="$(said_at 0 587 ", at a mail server's port") $(said_at 0 587 '') $(said_at 0 443 '') $(said_at 0 5900 ', at a screen-sharing port')"
[ "$n" = "1 0 1 0" ] && pass "a kind is read from its own port's reason alone" || fail "kinds read as $n"

mkfake
all_pass() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
}
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && grep -q "every check passed, $floor cases" "$T/out" && pass "a run with the floor's passes passes" || fail "the floor's run: exit $rc: $(tail -n 2 "$T/out")"
order=$(grep -o 'connections.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "connections.sh setup connections.sh cases connections.sh off connections.sh clean " ] && pass "the steps ran in order: setup, cases, off, clean" || fail "the steps ran as: $order"
for s in told off; do
	called "guard-daemon.sh install --test-root /Users/Shared/connections/agent-sh --log-level all --network $s" && pass "Guard was installed with the setting $s" || fail "no install with the setting $s"
done
all_pass $((floor - 2))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out2"
[ "$rc" = 1 ] && pass "a run one below its floor fails" || fail "below the floor: exit $rc"
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=off" "$driver" tahoe-base "$T/out3"
[ "$rc" = 1 ] && pass "a failing step fails the run" || fail "a failing off step: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && ! called "connections.sh cases" && pass "a build without the watch stops the run before any case" || fail "stale build: exit $rc"
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed mid-run, cleans up and uninstalls Guard" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"

done_with
