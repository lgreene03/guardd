#!/bin/sh
# test-stall-breaker.sh: shows that stall-breaker.sh frees a stalled open,
# against stall-standin.py, which stalls the opens of one scratch file alone,
# so nothing else on the machine waits. Run as root in the VM:
#
#   SRC=/home/admin/guard-src sh scripts/linux/test-stall-breaker.sh
#
# Each case prints "pass:" or "FAIL:"; the last line counts the failures.
set -u
SRC=${SRC:-/home/admin/guard-src}
T=/var/tmp/stall-breaker-test
SB="bash $SRC/scripts/linux/stall-breaker.sh"
LOG=/dev/shm/stall-breaker/log
fails=0
pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
if [ -f /dev/shm/stall-breaker/pid ] && kill -0 "$(cat /dev/shm/stall-breaker/pid)" 2> /dev/null; then
	echo "a stall-breaker already watches; stop it first"
	exit 2
fi
mkdir -p "$T"
printf 'probe\n' > "$T/probe"
rm -f "$LOG"

# The stand-in, its mark in place before anything else.
python3 "$SRC/scripts/linux/stall-standin.py" "$T/probe" > "$T/standin.out" 2>&1 &
standin=$!
i=0
while ! grep -q '^marked ' "$T/standin.out" 2> /dev/null && [ $i -lt 50 ]; do
	sleep 0.1
	i=$((i + 1))
done
if grep -q '^marked ' "$T/standin.out"; then pass "the stand-in marked $T/probe, pid $standin"; else fail "the stand-in did not mark: $(cat "$T/standin.out")"; fi

if timeout 2 cat "$T/probe" > /dev/null 2>&1; then
	fail "an open of the probe went through while the stand-in held it"
else
	pass "an open of the probe waits while the stand-in holds it (timeout 2 s)"
fi
if timeout 2 cat /etc/hostname > /dev/null 2>&1; then pass "an open of another file is untouched"; else fail "an open of /etc/hostname waited too"; fi

$SB start --probe "$T/probe" --target-pid "$standin" --timeout 3 --every 1 --for 60 > "$T/start.out" 2>&1
if grep -q '^stall-breaker: watching, pid ' "$T/start.out"; then pass "the stall-breaker started: $(cat "$T/start.out")"; else fail "the stall-breaker did not start: $(cat "$T/start.out")"; fi

i=0
while ! grep -q 'answered again after the kill' "$LOG" 2> /dev/null && [ $i -lt 30 ]; do
	sleep 1
	i=$((i + 1))
done
cat "$LOG"
if grep -q ' STALLED: probe ' "$LOG"; then pass "it saw the stall"; else fail "it did not see the stall"; fi
if grep -q " killed: pid $standin, as asked" "$LOG"; then pass "it killed the stand-in alone, pid $standin"; else fail "it did not kill the stand-in"; fi
if grep -q 'answered again after the kill' "$LOG"; then pass "the probe answered again after the kill"; else fail "the probe did not answer again"; fi
if kill -0 "$standin" 2> /dev/null; then fail "the stand-in still runs"; else pass "the stand-in is gone"; fi
if timeout 2 cat "$T/probe" > /dev/null 2>&1; then pass "an open of the probe goes through now"; else fail "an open of the probe still waits"; fi
if grep -q ' killed: guardd-linux pid ' "$LOG" || grep -q 'which holds a fanotify group' "$LOG"; then fail "it killed more than the stand-in"; else pass "it killed nothing else"; fi

$SB stop > /dev/null 2>&1
i=0
while ! grep -q 'watch ends' "$LOG" 2> /dev/null && [ $i -lt 15 ]; do
	sleep 1
	i=$((i + 1))
done
if grep -q 'watch ends' "$LOG"; then pass "it stopped when asked"; else fail "it did not stop when asked"; fi

kill -9 "$standin" 2> /dev/null
wait "$standin" 2> /dev/null
rm -f "$T/probe" "$T/standin.out" "$T/start.out"
rmdir "$T" 2> /dev/null
echo "test-stall-breaker: $fails failed"
[ "$fails" = 0 ]
