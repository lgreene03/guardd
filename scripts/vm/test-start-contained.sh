#!/bin/sh
# Host test of scripts/vm/start-contained.sh and scripts/vm/mark-contained.sh:
# that each VM is started under Softnet with the block on the host and the
# allowance of SSH, after sudo is asked for, that the marker is made for each in
# the background once the guest answers, holds one line naming the VM, is read
# back, and is never reported where it was not made, and that a guest that does
# not answer or cannot be written is said NOT MARKED with the command that
# fixes it; with stand-ins for tart and sudo and a folder for the guest's /run,
# and mutants of both. No VM is started and nothing outside this test's folder
# is written.
#
# Usage: sh scripts/vm/test-start-contained.sh
set -u
name=test-start-contained
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # the library of the host tests, beside this one.
. "$here/test-lib.sh"
start=$here/start-contained.sh
mark=$here/mark-contained.sh

for f in "$start" "$mark"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$start" "$mark"

mkdir -p "$T/bin" "$T/guest" "$T/tmp"
# The stand-in tart. `run` starts nothing. `exec VM true` answers once it has
# been asked more than FAKE_UP_AFTER times, or never ends where FAKE_HANG_ON is
# true, its process number kept in FAKE_PIDS. `exec VM sudo -n sh -c COMMAND sh VM`
# runs COMMAND here, as the guest would, with the guest's /run in $T/guest/VM,
# unless FAKE_WRITE_FAILS is set; a command not under sudo -n is refused, as a
# guest account that is not root would refuse it.
cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
echo "tart $*" >> "${FAKE_CALLS:?}"
case $1 in
run) exit 0 ;;
exec)
	vm=$2
	shift 2
	if [ "$1" = true ] && [ "${FAKE_HANG_ON:-}" = true ]; then
		echo $$ >> "${FAKE_PIDS:?}"
		exec sleep 600
	fi
	if [ "$1" = true ]; then
		c=$(cat "$FAKE_COUNT.$vm" 2> /dev/null || echo 0)
		c=$((c + 1))
		echo "$c" > "$FAKE_COUNT.$vm"
		[ "$c" -gt "${FAKE_UP_AFTER:-0}" ]
		exit $?
	fi
	[ "$1" = sudo ] && [ "$2" = -n ] || exit 1
	[ -z "${FAKE_WRITE_FAILS:-}" ] || exit 1
	if [ "${FAKE_HANG_ON:-}" = write ]; then
		echo $$ >> "${FAKE_PIDS:?}"
		exec sleep 600
	fi
	mkdir -p "$FAKE_GUEST/$vm"
	cmd=$(printf '%s' "$5" | sed "s#/run/guard-contained#$FAKE_GUEST/$vm/guard-contained#g; s#\[ -d /run \]#[ -d $FAKE_GUEST/$vm ]#")
	sh -c "$cmd" "$6" "$7"
	;;
esac
EOF
cat > "$T/bin/sudo" << 'EOF'
#!/bin/sh
echo "sudo $*" >> "${FAKE_CALLS:?}"
exit "${FAKE_SUDO_RC:-0}"
EOF
chmod 755 "$T/bin/tart" "$T/bin/sudo"

# limited SECONDS COMMAND...: the command, its output in $T/mark.out, ended past
# SECONDS (status 124), so that a script that waits for ever fails a test and
# does not hold it.
limited() {
	lim=$1
	shift
	"$@" > "$T/mark.out" 2>&1 &
	lp=$!
	li=0
	while kill -0 "$lp" 2> /dev/null; do
		if [ "$li" -ge $((lim * 10)) ]; then
			kill -9 "$lp" 2> /dev/null
			wait "$lp" 2> /dev/null
			return 124
		fi
		sleep 0.1
		li=$((li + 1))
	done
	wait "$lp"
}
# strays: the stand-in processes left, as the process numbers they kept say, ended.
strays() {
	n=0
	for sp in $(cat "$T/pids" 2> /dev/null); do
		if kill -0 "$sp" 2> /dev/null; then
			n=$((n + 1))
			kill -9 "$sp" 2> /dev/null
		fi
	done
	echo "$n"
}
# run_mark SCRIPT VM [ENV...]: the marking, with the stand-ins and a guest that
# is empty; sets rc and $T/mark.out.
run_mark() {
	rm -rf "$T/guest"
	mkdir -p "$T/guest"
	: > "$T/calls"
	rm -f "$T"/count.*
	rm_script=$1
	rm_vm=$2
	shift 2
	rm -f "$T/pids"
	limited 40 env PATH="$T/bin:$PATH" FAKE_CALLS="$T/calls" FAKE_COUNT="$T/count" FAKE_GUEST="$T/guest" FAKE_PIDS="$T/pids" MARK_PAUSE=0 "$@" sh "$rm_script" $rm_vm
	rc=$?
}

run_mark "$mark" vm1
line=$(cat "$T/guest/vm1/guard-contained" 2> /dev/null)
case $line in "contained vm=vm1 at="[0-9]*) m_ok=yes ;; *) m_ok=no ;; esac
[ "$rc" = 0 ] && [ "$m_ok" = yes ] && grep -q "^marked: vm1: contained vm=vm1 at=[0-9]*$" "$T/mark.out" && pass "mark-contained.sh: a guest that answers is given the marker, one line naming it, and it says marked" || fail "mark-contained.sh: exit $rc, marker \"$line\", said: $(tail -n 2 "$T/mark.out")"
[ "$(wc -l < "$T/guest/vm1/guard-contained" | tr -d ' ')" = 1 ] && [ ! -e "$T/guest/vm1/guard-contained.new" ] && pass "mark-contained.sh: the marker is one line, and no half-written file is left" || fail "mark-contained.sh: the marker's lines, or a file left"
grep -q "^tart exec vm1 sudo -n sh -c " "$T/calls" && pass "mark-contained.sh: the marker is written as root, by sudo -n" || fail "mark-contained.sh: the marker is not written under sudo -n"

run_mark "$mark" vm1 FAKE_UP_AFTER=3
[ "$rc" = 0 ] && [ -f "$T/guest/vm1/guard-contained" ] && [ "$(grep -c '^tart exec vm1 true$' "$T/calls")" = 4 ] && pass "mark-contained.sh: a guest that answers on the fourth try is waited for, and marked" || fail "mark-contained.sh: a slow guest: exit $rc, $(grep -c 'exec vm1 true' "$T/calls") asks"

run_mark "$mark" vm1 FAKE_UP_AFTER=100 MARK_TRIES=3
[ "$rc" = 1 ] && grep -q "^NOT MARKED: vm1 did not answer tart exec in 3 tries" "$T/mark.out" && grep -q "sh scripts/vm/mark-contained.sh vm1" "$T/mark.out" && [ ! -e "$T/guest/vm1/guard-contained" ] && [ "$(grep -c '^tart exec vm1 true$' "$T/calls")" = 3 ] && pass "mark-contained.sh: a guest that never answers is asked a bounded number of times, then NOT MARKED, exit 1, with the command that marks it" || fail "mark-contained.sh: a silent guest: exit $rc: $(tail -n 2 "$T/mark.out")"

run_mark "$mark" vm1 FAKE_WRITE_FAILS=1
[ "$rc" = 1 ] && grep -q '^NOT MARKED: vm1 answered, but the marker could not be written and read back (got "")' "$T/mark.out" && [ ! -e "$T/guest/vm1/guard-contained" ] && pass "mark-contained.sh: a guest that answers but cannot be written is NOT MARKED, exit 1, and says what was read back" || fail "mark-contained.sh: a write that fails: exit $rc: $(tail -n 2 "$T/mark.out")"

# A call to the guest that never ends is ended, within a bound, and none is left running.
run_mark "$mark" vm1 FAKE_HANG_ON=true MARK_TRIES=2 MARK_EXEC_WITHIN=1
left=$(strays)
[ "$rc" = 1 ] && grep -q '^NOT MARKED: vm1 did not answer tart exec in 2 tries' "$T/mark.out" && [ "$left" = 0 ] && [ ! -e "$T/guest/vm1/guard-contained" ] && pass "mark-contained.sh: a guest whose tart exec never ends is given up on after a bound, said NOT MARKED, and no process of it is left" || fail "mark-contained.sh: a call that hangs: exit $rc, $left left running: $(tail -n 2 "$T/mark.out")"
run_mark "$mark" vm1 FAKE_HANG_ON=write MARK_EXEC_WITHIN=1
left=$(strays)
[ "$rc" = 1 ] && grep -q '^NOT MARKED: vm1 answered, but the marker could not be written' "$T/mark.out" && [ "$left" = 0 ] && [ ! -e "$T/guest/vm1/guard-contained" ] && pass "mark-contained.sh: a write that never ends is ended after a bound, said NOT MARKED, and no process of it is left" || fail "mark-contained.sh: a write that hangs: exit $rc, $left left running: $(tail -n 2 "$T/mark.out")"

run_mark "$mark" ""
[ "$rc" = 2 ] && grep -q '^usage: mark-contained.sh VM' "$T/mark.out" && [ ! -s "$T/calls" ] && pass "mark-contained.sh: with no VM named it says how it is used, exit 2, and asks no guest" || fail "mark-contained.sh: no name: exit $rc"

# start-contained.sh: each VM started under Softnet, sudo asked for first, and
# each marked in the background; the host's own folder holds the logs.
run_start() {
	rm -rf "$T/guest" "$T/tmp"
	mkdir -p "$T/guest" "$T/tmp"
	: > "$T/calls"
	rm -f "$T"/count.*
	rs_script=$1
	shift
	env PATH="$T/bin:$PATH" FAKE_CALLS="$T/calls" FAKE_COUNT="$T/count" FAKE_GUEST="$T/guest" MARK_PAUSE=0 TMPDIR="$T/tmp" "$@" > "$T/start.out" 2>&1 < /dev/null
	rc=$?
}
# waits up to 10 s for the marking in the background to have said something.
marked_log() {
	i=0
	while [ "$i" -lt 100 ]; do
		grep -q -e '^marked:' -e '^NOT MARKED' "$T/tmp/tart-$1-marker.log" 2> /dev/null && return 0
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}
run_start "$start" sh "$start" vm1 vm2
marked_log vm1
marked_log vm2
first=$(sed -n '1p' "$T/calls")
[ "$rc" = 0 ] && [ "$first" = "sudo -v" ] && pass "start-contained.sh: sudo is asked for once, before any VM is started" || fail "start-contained.sh: exit $rc, first call \"$first\""
[ "$(grep -c '^tart run --no-graphics --net-softnet-block=out @host --net-softnet-allow=in proto tcp @host port 22 vm[12]$' "$T/calls")" = 2 ] && pass "start-contained.sh: each VM is started under Softnet with the block on the host and the allowance of SSH" || fail "start-contained.sh: the tart run lines: $(grep '^tart run' "$T/calls")"
[ -f "$T/tmp/tart-vm1.log" ] && [ -f "$T/tmp/tart-vm2.log" ] && pass "start-contained.sh: each VM has a log of its own" || fail "start-contained.sh: no log for a VM"
grep -q "^contained vm=vm1 at=[0-9]*$" "$T/guest/vm1/guard-contained" 2> /dev/null && grep -q "^contained vm=vm2 at=[0-9]*$" "$T/guest/vm2/guard-contained" 2> /dev/null && grep -q '^marked: vm1:' "$T/tmp/tart-vm1-marker.log" && grep -q '^marked: vm2:' "$T/tmp/tart-vm2-marker.log" && pass "start-contained.sh: each VM is marked in the background, and its own log says so" || fail "start-contained.sh: the marking: $(cat "$T/tmp/tart-vm1-marker.log" "$T/tmp/tart-vm2-marker.log" 2> /dev/null | tr '\n' ' ')"
grep -q "^Marking vm1 contained once it answers; log .*tart-vm1-marker.log$" "$T/start.out" && pass "start-contained.sh: it says where each marking's log is" || fail "start-contained.sh: its words: $(cat "$T/start.out")"
run_start "$start" FAKE_UP_AFTER=100 MARK_TRIES=2 sh "$start" vm1
marked_log vm1
grep -q '^NOT MARKED: vm1' "$T/tmp/tart-vm1-marker.log" && [ ! -e "$T/guest/vm1/guard-contained" ] && pass "start-contained.sh: a guest that does not answer is said NOT MARKED in its log, and no marker is made" || fail "start-contained.sh: a silent guest: $(cat "$T/tmp/tart-vm1-marker.log" 2> /dev/null)"
run_start "$start" sh "$start"
[ "$rc" = 2 ] && grep -q '^usage: start-contained.sh' "$T/start.out" && [ ! -s "$T/calls" ] && pass "start-contained.sh: with no VM named it says how it is used, exit 2, and starts nothing" || fail "start-contained.sh: no VM: exit $rc, calls $(cat "$T/calls")"
run_start "$start" FAKE_SUDO_RC=1 sh "$start" vm1
[ "$rc" != 0 ] && ! grep -q '^tart ' "$T/calls" && pass "start-contained.sh: where sudo is refused, no VM is started" || fail "start-contained.sh: sudo refused: exit $rc, calls $(cat "$T/calls")"

# Mutants of each script, caught by the cases above.
marktest() {
	# marktest SCRIPT: the count of expectations unmet, for a guest that answers, a silent one and a write that fails.
	run_mark "$1" vm1
	mt_bad=0
	grep -q "^marked: vm1: contained vm=vm1 at=[0-9]*$" "$T/mark.out" && [ "$rc" = 0 ] || mt_bad=$((mt_bad + 1))
	run_mark "$1" vm1 FAKE_UP_AFTER=100 MARK_TRIES=2
	[ "$rc" = 1 ] && grep -q '^NOT MARKED' "$T/mark.out" || mt_bad=$((mt_bad + 1))
	run_mark "$1" vm1 FAKE_WRITE_FAILS=1
	[ "$rc" = 1 ] && grep -q '^NOT MARKED' "$T/mark.out" && ! grep -q '^marked:' "$T/mark.out" || mt_bad=$((mt_bad + 1))
	run_mark "$1" vm1 FAKE_HANG_ON=true MARK_TRIES=2 MARK_EXEC_WITHIN=1
	[ "$rc" = 1 ] && grep -q '^NOT MARKED' "$T/mark.out" || mt_bad=$((mt_bad + 1))
	[ "$(strays)" = 0 ] || mt_bad=$((mt_bad + 1))
	run_mark "$1" vm1 FAKE_HANG_ON=write MARK_EXEC_WITHIN=1
	[ "$rc" = 1 ] && grep -q '^NOT MARKED' "$T/mark.out" || mt_bad=$((mt_bad + 1))
	[ "$(strays)" = 0 ] || mt_bad=$((mt_bad + 1))
	echo "$mt_bad"
}
markcaught() {
	mc_name=$1
	if mutate "$mark" "$T/mutant-mark.sh"; then
		[ "$(marktest "$T/mutant-mark.sh")" != 0 ] && pass "mark-contained.sh mutant $mc_name: caught" || fail "mark-contained.sh mutant $mc_name: not caught"
	else
		fail "mark-contained.sh mutant $mc_name: its text is not in the script exactly once"
	fi
}
[ "$(marktest "$mark")" = 0 ] && pass "mark-contained.sh: the three cases are met by the script as it is" || fail "mark-contained.sh: the three cases are not met as it is"
markcaught "what is read back is not looked at" << 'EOF'
"contained vm=$vm at="[0-9]*)
===
*)
EOF
markcaught "the marker says another word first" << 'EOF'
printf "contained vm=%s at=%s\n"
===
printf "started vm=%s at=%s\n"
EOF
markcaught "a guest that never answers is said marked" << 'EOF'
		exit 1
	fi
	sleep "$pause"
===
		exit 0
	fi
	sleep "$pause"
EOF
markcaught "the marker is not written as root" << 'EOF'
tart exec "$vm" sudo -n sh -c
===
tart exec "$vm" sh -c
EOF
markcaught "the wait for the guest is not bounded" << 'EOF'
until bounded "$within" tart exec "$vm" true > /dev/null; do
===
until tart exec "$vm" true > /dev/null 2>&1; do
EOF
markcaught "the write is not bounded" << 'EOF'
line=$(bounded "$within" tart exec "$vm" sudo -n sh -c "$guest" mark "$vm")
===
line=$(tart exec "$vm" sudo -n sh -c "$guest" mark "$vm" 2> /dev/null)
EOF
markcaught "a call past its bound is not ended" << 'EOF'
			kill "$b_pid" 2> /dev/null
			sleep 1
			kill -9 "$b_pid" 2> /dev/null
===
			sleep 1
EOF
markcaught "a failed write is said marked" << 'EOF'
	echo "NOT MARKED: $vm answered, but
===
	echo "marked: $vm answered, but
EOF
starttest() {
	# starttest SCRIPT: the count of expectations unmet, for two VMs.
	run_start "$1" sh "$1" vm1 vm2
	marked_log vm1
	marked_log vm2
	st_bad=0
	[ "$(grep -c '^tart run --no-graphics --net-softnet-block=out @host --net-softnet-allow=in proto tcp @host port 22 vm[12]$' "$T/calls")" = 2 ] || st_bad=$((st_bad + 1))
	grep -q '^marked: vm1:' "$T/tmp/tart-vm1-marker.log" 2> /dev/null && grep -q '^marked: vm2:' "$T/tmp/tart-vm2-marker.log" 2> /dev/null || st_bad=$((st_bad + 1))
	[ "$(sed -n '1p' "$T/calls")" = "sudo -v" ] || st_bad=$((st_bad + 1))
	echo "$st_bad"
}
startcaught() {
	sc_name=$1
	if mutate "$start" "$T/mutant-start.sh"; then
		cp "$mark" "$T/mark-contained.sh"
		[ "$(starttest "$T/mutant-start.sh")" != 0 ] && pass "start-contained.sh mutant $sc_name: caught" || fail "start-contained.sh mutant $sc_name: not caught"
	else
		fail "start-contained.sh mutant $sc_name: its text is not in the script exactly once"
	fi
}
cp "$mark" "$T/mark-contained.sh"
cp "$start" "$T/start-contained.sh"
[ "$(starttest "$T/start-contained.sh")" = 0 ] && pass "start-contained.sh: the cases are met by the script as it is, run from a folder of its own with the marker script beside it" || fail "start-contained.sh: not met as it is: $(starttest "$T/start-contained.sh")"
startcaught "no VM is marked" << 'EOF'
	nohup sh "$here/mark-contained.sh" "$vm" < /dev/null > "$marker_log" 2>&1 &
===
	true
EOF
startcaught "the host is not blocked" << 'EOF'
--net-softnet-block="out @host" \
===
\
EOF
startcaught "sudo is not asked for" << 'EOF'
sudo -v
for vm in
===
true
for vm in
EOF

done_with
