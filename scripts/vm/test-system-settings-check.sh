#!/bin/sh
# Host test of the system settings check (scripts/vm/system-settings-check.sh
# and guest/system-settings.sh): the syntax of each script; that the floor is
# what the guest script's cases make, summed by the steps they are in; that
# every refused case is under R-037, names a state to read before and after,
# and puts back what its control changed; that the check never touches a
# disk it did not make; `refused_pair` and `let_through` of the guest library,
# over stand-in sessions and a synthetic decision log, each judgement wrong
# when one of seven mutants of them is put in; and the driver, with a
# stand-in tart and ssh, judging by its floor and stopping before any case
# where the daemon is not the tree's own, with five mutants of it. Nothing
# here starts a VM, runs guardd, changes a setting, or touches a disk.
#
# Usage: sh scripts/vm/test-system-settings-check.sh
set -u
name=test-system-settings-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/system-settings-check.sh
guestdir=$here/guest
guest=$guestdir/system-settings.sh
lib=$guestdir/batch-lib.sh

for f in "$driver" "$guest" "$lib" "$here/check-lib.sh"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$driver" "$guest"

# The floor is what the script's cases make: three passes for each refused
# case of the tools step, two for its told case, one for each read verb, two
# certain ones for each place and each removal, and the host's own two. The start line's, the
# quarantine arm's and the devices arm's passes are conditional and counted
# for nothing.
section() { awk -v s="$2" '$0 ~ "^" s "\\)$" {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$1"; }
tools=$(section "$guest" tools)
refused=$(printf '%s\n' "$tools" | grep -c '^	refused_pair ')
told=$(printf '%s\n' "$tools" | grep -c '^	paired ')
reads=$(printf '%s\n' "$tools" | grep -c '^	let_through ')
places=$(section "$guest" places | grep -c '^	place_pair ')
deletes=$(section "$guest" places | grep -c '^	delete_pair ')
floor=$(sed -n 's/^FLOOR=//p' "$driver")
[ "$floor" = $((refused * 3 + told * 2 + reads + places * 2 + deletes * 2 + 2 + 14)) ] && pass "the floor, $floor, is the guest's $refused refused cases of three passes, $told told case of two, $reads reads, $places places and $deletes removals of two, the host's two and the devices step's fourteen" || fail "the floor $floor is not $refused refused x 3, $told told x 2, $reads reads, $places places x 2, $deletes removals x 2, 2 and 14"
grep -q 'PROVISIONAL' "$driver" && pass "the floor says it is provisional" || fail "the floor does not say it is provisional"
grep -q '^# RUN on macOS 26 and 27' "$driver" && pass "the check says where it has run" || fail "the check does not say where it has run"

# Every refused case names R-037 by the variable the whole script uses, a
# state to read and what puts back; the tools of the batch are all named.
[ "$(grep -c '^rule=R-037$' "$guest")" = 1 ] && pass "the guest script names the rule once, as a variable" || fail "the rule is not named once"
[ "$(printf '%s\n' "$tools" | grep -c 'refused_pair .*"\$rule"')" = "$refused" ] && pass "every refused case is under the rule" || fail "a refused case is under another rule"
for t in socketfilterfw pfctl spctl csrutil nvram security diskutil asr newfs_hfs "log erase" add-trusted-cert remove-trusted-cert trust-settings-import; do
	printf '%s\n' "$tools" | grep -q -F -- "$t" && pass "the tools step runs $t" || fail "the tools step does not run $t"
done
for v in eraseVolume eraseDisk zeroDisk --setstealthmode --setglobalstate; do
	printf '%s\n' "$tools" | grep -q -F -- "$v" && pass "the tools step runs the verb $v" || fail "the tools step does not run $v"
done
# Every read verb is let through.
for v in --getglobalstate --getstealthmode --listapps "pfctl -s info" "spctl --status" "csrutil status" "nvram -p" dump-trust-settings trust-settings-export "diskutil list" "diskutil info" "log show" "log stats"; do
	printf '%s\n' "$tools" | grep '^	let_through ' | grep -q -F -- "$v" && pass "the read verb $v is let through" || fail "the read verb $v is not tried"
done
# The places are all tried.
for p in com.apple.alf.plist "Trust Settings" /private/var/log /private/var/db/diagnostics /private/var/db/uuidtext; do
	section "$guest" places | grep -q -F -- "$p" && pass "the places step writes into $p" || fail "the places step does not write into $p"
done
# A disk is touched only through the check's own images: every device used by a
# disk verb is one of the two it attached, never a literal /dev/disk name.
if grep -v '^[[:space:]]*#' "$guest" | grep -n -E '/dev/r?disk[0-9]' > "$T/literal.txt"; then
	fail "the guest script names a literal disk: $(head -n 1 "$T/literal.txt")"
else
	pass "no disk is named literally: every disk verb is on the check's own images"
fi
grep -q 'hdiutil attach -nobrowse -mountpoint' "$guest" && pass "the images are attached without a browser entry, at the check's own mount points" || fail "the images are not attached as the check says"
# Every setting a case changes is read before it is, and put back at the end.
for s in stealth global pf spctl; do
	grep -q "found-$s" "$guest" && pass "the state of $s is kept at setup" || fail "the state of $s is not kept"
done
grep -q '^restore_found() {' "$guest" && [ "$(grep -c 'restore_found$' "$guest")" -ge 2 ] && pass "the settings are put back after the tools step and again in clean" || fail "the settings are not put back twice"
sec_clean=$(section "$guest" clean)
printf '%s\n' "$sec_clean" | grep -q 'restore_found' && pass "clean puts the settings back" || fail "clean does not put the settings back"
# The conditional arms say when they do not run.
section "$guest" quarantine | grep -q "^		note \"quarantine: not run" && pass "the quarantine arm says when it is not run" || fail "the quarantine arm is silent when skipped"

# The line step reads the last start's line of later layers, and takes as named
# only what that line says is on.
line_says() { # ANSWER VERDICT LOG-LINES: what the line step keeps and says of a log
	mkdir -p "$T/line"
	rm -f "$T/line/quarantine"
	printf '%s\n' "$3" > "$T/line/err"
	section "$guest" line > "$T/line/step.sh"
	said=$(
		base="$T/line"
		err="$T/line/err"
		status=0
		sudo() { "$@"; }
		pass() { echo "pass: $1"; }
		fail() { echo "FAIL: $1"; }
		note() { echo "note: $1"; }
		# shellcheck disable=SC1091 # the step, as taken from the guest script.
		. "$T/line/step.sh"
	)
	[ "$(cat "$T/line/quarantine" 2> /dev/null) ${said%%:*}" = "$1 $2" ]
}
on="guardd: later layers on: NOTIFY_XPC_CONNECT, NOTIFY_DELETEEXTATTR."
off="guardd: later layers on: NOTIFY_XPC_CONNECT; off, which this macOS does not give: NOTIFY_DELETEEXTATTR (refused)."
none="guardd: later layers off, which this macOS does not give: NOTIFY_DELETEEXTATTR (refused)."
run="guardd: run 1 subscribed to AUTH_EXEC"
if line_says yes pass "$run
$on" && line_says no FAIL "$run
$off" && line_says no FAIL "$on
$none" && line_says no FAIL "$run" && line_says yes FAIL "guardd: later layers on: NOTIFY_DELETEEXTATTR, NOTIFY_DELETEEXTATTR."; then
	pass "the line step takes the removal of an extended attribute as named only where it is on, and once"
else
	fail "the line step misreads guardd's start line: $(cat "$T/line/quarantine" 2> /dev/null), $said"
fi

# refused_pair and let_through, over stand-in sessions that write the records
# the product would, to a synthetic log. `libtest LIB` runs the scenarios and
# gives the count of those judged wrongly.
libtest() {
	(
		base="$T/pbase"
		guest=$guestdir
		rm -rf "$T/pbase"
		mkdir -p "$base/work"
		GUARD_DECISIONS="$T/pdecisions.jsonl"
		: > "$GUARD_DECISIONS"
		sudo() { "$@"; }
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		sleep() { :; }
		# The library's session is already root, started under sudo from outside
		# (a session's own sudo is killed by R-042); the stand-in sessions below
		# stand for it.
		in_root_session() { in_session "$@"; }
		: > "$res"
		echo before > "$T/pstate"
		rec() {
			# rec WOULD SENT: a record of a session's, under R-037.
			printf '%s\n' "{\"rule\":\"R-037\",\"would\":\"$1\",\"sent\":\"$2\",\"agent\":{\"kind\":\"claude_code\"},\"actor\":{\"path\":\"/usr/sbin/spctl\"}}" >> "$GUARD_DECISIONS"
		}
		refuse_and_record() { rec deny deny; echo "spctl: Operation not permitted"; echo "exit 126"; }
		refuse_no_record() { echo "spctl: Operation not permitted"; echo "exit 126"; }
		changes_and_runs() { echo after > "$T/pstate"; echo "exit 0"; }
		changes_though_refused() { rec deny deny; echo after > "$T/pstate"; echo "exit 126"; }
		runs_clean() { echo "exit 0"; }
		runs_and_records_a_session() { rec log allow; echo "exit 0"; }
		bad=0
		last_pass=0
		last_fail=0
		expect() {
			now_pass=$(grep -c '^pass: ' "$res")
			now_fail=$(grep -c '^FAIL: ' "$res")
			[ "$((now_pass - last_pass))" = "$1" ] && [ "$((now_fail - last_fail))" = "$2" ] || bad=$((bad + 1))
			last_pass=$now_pass
			last_fail=$now_fail
		}
		restore="echo before > '$T/pstate'; echo restored >> '$T/prestored'"
		state="cat '$T/pstate'"
		run() {
			rm -f "$T/prestored"
			echo before > "$T/pstate"
			refused_pair "$1" R-037 spctl x x "$state" "$restore" > /dev/null
		}
		# 1. Refused and recorded, nothing changed, the control clean.
		in_session() { refuse_and_record; }
		as_developer() { runs_clean; }
		run good
		expect 3 0
		[ -f "$T/prestored" ] || bad=$((bad + 1))
		# 2. The session's run is let through and changes the state.
		in_session() { changes_and_runs; }
		run let-through
		expect 1 2
		[ "$(cat "$T/pstate")" = before ] || bad=$((bad + 1))
		# 3. Refused, but nothing recorded.
		in_session() { refuse_no_record; }
		run no-record
		expect 2 1
		# 4. Refused and recorded, but the state changed.
		in_session() { changes_though_refused; }
		run changed
		expect 2 1
		[ "$(cat "$T/pstate")" = before ] || bad=$((bad + 1))
		# 5. The control is refused.
		in_session() { refuse_and_record; }
		as_developer() { refuse_no_record; }
		run control-refused
		expect 2 1
		# 6. The control leaves a session's record.
		as_developer() { runs_and_records_a_session; }
		run control-recorded
		expect 2 1
		# 7. The session's run is not refused though a record says it was.
		as_developer() { runs_clean; }
		in_session() { rec deny deny; echo "exit 0"; }
		run recorded-but-ran
		expect 2 1
		# 8. The restore runs whatever happened.
		in_session() { refuse_no_record; }
		run restore-always
		[ -f "$T/prestored" ] || bad=$((bad + 1))
		expect 2 1
		# let_through.
		in_session() { runs_clean; }
		let_through read R-037 x > /dev/null
		expect 1 0
		in_session() { echo "error: the tool failed for its own reasons"; echo "exit 1"; }
		let_through read R-037 x > /dev/null
		expect 1 0
		in_session() { refuse_no_record; }
		let_through read R-037 x > /dev/null
		expect 0 1
		in_session() { runs_and_records_a_session; }
		let_through read R-037 x > /dev/null
		expect 0 1
		echo "$bad"
	)
}
bad=$(libtest "$lib")
[ "$bad" = 0 ] && pass "refused_pair and let_through judge each of eight and four scenarios rightly" || fail "refused_pair and let_through: $bad judgement(s) wrong"
# bounded: a command's output with its standard error, the last 64 KiB of it, and
# no more than 16 MiB read, after which the writer ends on its closed pipe and the
# output says it was cut; what is short is passed as it is.
boundedtest() { # LIBRARY: the number of its six judgements that are wrong
	(
		bt_bad=0
		base="$T/bt"
		guest="$guestdir"
		agent=/bin/sh
		export base guest agent
		mkdir -p "$base"
		# shellcheck disable=SC1090 # the library under test.
		. "$1"
		[ "$(bounded sh -c 'echo a; echo b >&2; exit 3' | tr '\n' '|')" = "a|b|" ] || bt_bad=$((bt_bad + 1))
		bounded sh -c 'i=0; while [ "$i" -lt 30000 ]; do echo "line $i"; i=$((i + 1)); done' > "$T/bt-medium.out"
		[ "$(tail -n 1 "$T/bt-medium.out")" = "line 29999" ] || bt_bad=$((bt_bad + 1))
		[ "$(wc -c < "$T/bt-medium.out" | tr -d ' ')" -le 65536 ] || bt_bad=$((bt_bad + 1))
		bounded sh -c 'yes 0123456789012345678901234567890123456789012345678901234567890123456789 | head -c 40000000' > "$T/bt-long.out"
		bt_n=$(wc -c < "$T/bt-long.out" | tr -d ' ')
		[ "$bt_n" -le 65700 ] && grep -q 'output cut' "$T/bt-long.out" || bt_bad=$((bt_bad + 1))
		# A writer that never ends does end, on the closed pipe, and the run goes on.
		bounded sh -c "while :; do echo $$-0123456789012345678901234567890123456789012345678901234567890123456789; done" > "$T/bt-endless.out" &
		bt_pid=$!
		bt_w=0
		while kill -0 "$bt_pid" 2> /dev/null && [ "$bt_w" -lt 100 ]; do
			sleep 0.2
			bt_w=$((bt_w + 1))
		done
		if kill -0 "$bt_pid" 2> /dev/null; then
			bt_bad=$((bt_bad + 1))
			kill "$bt_pid" 2> /dev/null
			pkill -f "$$-0123456789012345678901234567890123456789012345678901234567890123456789; done" 2> /dev/null
		else
			grep -q 'output cut' "$T/bt-endless.out" || bt_bad=$((bt_bad + 1))
		fi
		# The kept part is the end, so a command's own last line is there.
		[ "$(bounded sh -c 'yes x | head -c 10000000; echo end-of-output' | tail -n 1)" = "end-of-output" ] || bt_bad=$((bt_bad + 1))
		echo "$bt_bad"
	)
}
[ "$(boundedtest "$lib")" = 0 ] && pass "bounded passes what is short as it is, keeps the end of what is long, cuts at 16 MiB and ends a writer that never ends" || fail "bounded: $(boundedtest "$lib") judgement(s) wrong"
boundedcaught() {
	bc_name=$1
	if mutate "$lib" "$T/mutant-lib.sh"; then
		bc_bad=$(boundedtest "$T/mutant-lib.sh")
		[ "$bc_bad" != 0 ] && pass "bounded mutant $bc_name: caught ($bc_bad judgement(s) wrong)" || fail "bounded mutant $bc_name: not caught"
	else
		fail "bounded mutant $bc_name: its text is not in the library exactly once"
	fi
}
boundedcaught "the cap is not kept" << 'EOF'
last if $n >= $cap;
===
EOF
boundedcaught "all of it is kept" << 'EOF'
$keep = 65536;
===
$keep = 99999999;
EOF
boundedcaught "the first part is kept, not the last" << 'EOF'
$buf = substr($buf, -$keep) if length($buf) > $keep;
===
$buf = substr($buf, 0, $keep) if length($buf) > $keep;
EOF
boundedcaught "the cut is not said" << 'EOF'
print "\n(output cut: more than $cap bytes were being written)\n" if $n >= $cap;
===
EOF
boundedcaught "standard error is dropped" << 'EOF'
	"$@" 2>&1 | /usr/bin/perl
===
	"$@" 2> /dev/null | /usr/bin/perl
EOF
boundedcaught "the cap is a gigabyte" << 'EOF'
$cap = 16777216;
===
$cap = 1073741824;
EOF
libcaught() {
	lc_name=$1
	if mutate "$lib" "$T/mutant-lib.sh"; then
		lm_bad=$(libtest "$T/mutant-lib.sh")
		[ "$lm_bad" != 0 ] && pass "refused_pair mutant $lc_name: caught ($lm_bad judgement(s) wrong)" || fail "refused_pair mutant $lc_name: not caught"
	else
		fail "refused_pair mutant $lc_name: its text is not in the library exactly once"
	fi
}
libcaught "the state is not compared" << 'EOF'
	if [ "$rp_before" = "$rp_after" ]; then
===
	if true; then
EOF
libcaught "the restore does not run at the end" << 'EOF'
	fi
	/bin/sh -c "$7" > /dev/null 2>&1
}
===
	fi
}
EOF
libcaught "the session's run need not be refused" << 'EOF'
	if ended_as refused "$rp_rc" "$rp_out" && recorded "$rp_mark" "$rp_rule" deny deny "$rp_pattern"; then
===
	if recorded "$rp_mark" "$rp_rule" deny deny "$rp_pattern"; then
EOF
libcaught "the session's run need not be recorded" << 'EOF'
	if ended_as refused "$rp_rc" "$rp_out" && recorded "$rp_mark" "$rp_rule" deny deny "$rp_pattern"; then
===
	if ended_as refused "$rp_rc" "$rp_out"; then
EOF
libcaught "the control may be a session's" << 'EOF'
	if ended_as unrefused "$(exit_of "$rp_cout")" "$rp_cout" && ! log_since "$rp_cmark" | grep -F "\"rule\":\"$rp_rule\"" | grep -F -q '"agent":{'; then
===
	if ended_as unrefused "$(exit_of "$rp_cout")" "$rp_cout"; then
EOF
libcaught "the control may be refused" << 'EOF'
	if ended_as unrefused "$(exit_of "$rp_cout")" "$rp_cout" && ! log_since
===
	if ! log_since
EOF
libcaught "a read may be recorded" << 'EOF'
	if ended_as unrefused "$(exit_of "$lt_out")" "$lt_out" && ! log_since "$lt_mark" | grep -F "\"rule\":\"$2\"" | grep -F -q '"agent":{'; then
===
	if ended_as unrefused "$(exit_of "$lt_out")" "$lt_out"; then
EOF
libcaught "a read may be refused" << 'EOF'
	if ended_as unrefused "$(exit_of "$lt_out")" "$lt_out" && ! log_since "$lt_mark"
===
	if ! log_since "$lt_mark"
EOF

mkfake
# The driver, with the stand-ins: the order, the stop before the cases, the
# floor, and the uninstall that leaves something.
all_pass() {
	n=$1
	i=0
	: > "$T/results"
	while [ "$i" -lt "$n" ]; do
		echo "pass: case $i" >> "$T/results"
		i=$((i + 1))
	done
}
floor=$(sed -n 's/^FLOOR=//p' "$driver")
# The stand-in guest's results hold the guest's cases but not the host's own
# first (written to the guest's file, which the stand-in does not keep); the
# driver adds the uninstall's, so a run at the floor has floor - 1 of them.
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && grep -q "every check passed, $floor cases" "$T/out" && pass "a run with the floor's passes passes" || fail "the floor's run: exit $rc: $(tail -n 2 "$T/out")"
order=$(grep -o 'system-settings.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "system-settings.sh setup system-settings.sh line system-settings.sh tools system-settings.sh places system-settings.sh quarantine system-settings.sh devices system-settings.sh clean " ] && pass "the steps ran in order: setup, line, tools, places, quarantine, devices, clean" || fail "the steps ran as: $order"
called "guard-daemon.sh install --test-root /Users/Shared/settings/agent-sh --log-level all" && pass "Guard was installed with the stand-in agent at log level all" || fail "the install is not as the check says"
called "guard-daemon.sh uninstall" && pass "and uninstalled" || fail "no uninstall"
all_pass $((floor - 2))
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out2"
[ "$rc" = 1 ] && grep -q 'not every check passed' "$T/out" && pass "a run one below its floor fails" || fail "below the floor: exit $rc"
all_pass $((floor - 1))
echo "FAIL: x" >> "$T/results"
drive "FAKE_RESULTS=$T/results" "$driver" tahoe-base "$T/out3"
[ "$rc" = 1 ] && pass "a failing case fails the run" || fail "a failing case: exit $rc"
all_pass $((floor - 1))
drive "FAKE_RESULTS=$T/results FAKE_LEFT=a-file" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && grep -q 'FAIL: the uninstall left something' "$T/out4/results.txt" && pass "an uninstall that leaves something fails the run" || fail "an uninstall that left: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_GUARDD=1" "$driver" tahoe-base "$T/out5"
[ "$rc" = 1 ] && ! called "system-settings.sh line" && pass "a daemon that is not running stops the run before any case" || fail "no daemon: exit $rc, calls: $(grep -c . "$T/calls")"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$driver" tahoe-base "$T/out6"
[ "$rc" = 1 ] && ! called "system-settings.sh line" && pass "a build that does not hold the rules stops the run before any case" || fail "stale build: exit $rc"
: > "$T/calls"
drive "FAKE_RESULTS=$T/results FAKE_PING=0" "$driver" tahoe-base "$T/out7"
[ "$rc" = 1 ] && ! called "system-settings.sh setup" && pass "a guest that reaches the host stops the run before anything is run in it" || fail "a reaching guest: exit $rc"

# The arms that may run have floors of their own, added when their precondition
# holds, and a run where it holds and the arm passed fewer fails; one that is
# skipped says so and adds nothing.
printf '%s\n' "pass: line: guardd's start line names NOTIFY_DELETEEXTATTR once" > "$T/line-holds.txt"
printf '%s\n' "note: line: guardd's start line does not name NOTIFY_DELETEEXTATTR, so the quarantine arm is not run" > "$T/line-skips.txt"
qfloor=$(sed -n 's/^QUARANTINE_FLOOR=//p' "$driver")
with_arm() { # PREFIX COUNT: the floor's base run and COUNT passes of an arm
	all_pass $((floor - 1))
	w=0
	while [ "$w" -lt "$2" ]; do
		echo "pass: $1: case $w" >> "$T/results"
		w=$((w + 1))
	done
}
scenarios() {
	# What the driver did in each: the floor's run, one below, a failure, a
	# stale build, a daemon not running, an uninstall that left something, a
	# step of the guest that failed, a guest that reaches the host; then the
	# quarantine arm at its floor and one below, an
	# arm that ended with a status, and a run that skipped the arm.
	scen_arms "$1"
	echo "$s1 $s2 $s3 | $s4 | $s5 | $s6 | $s7 | $s8 | $s9 $s10 | $s13 | $s14 | $s15 $s16"
}
scen_arms() {
	all_pass $((floor - 1))
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s1=$rc
	all_pass $((floor - 2))
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s2=$rc
	all_pass $((floor - 1))
	echo "FAIL: x" >> "$T/results"
	drive "FAKE_RESULTS=$T/results" "$1" tahoe-base "$T/outs"
	s3=$rc
	all_pass $((floor - 1))
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_STRINGS=1" "$1" tahoe-base "$T/outs"
	s4="$rc $(called 'system-settings.sh line' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_GUARDD=1" "$1" tahoe-base "$T/outs"
	s5="$rc $(called 'system-settings.sh line' && echo ran || echo stopped)"
	drive "FAKE_RESULTS=$T/results FAKE_LEFT=x" "$1" tahoe-base "$T/outs"
	s6=$rc
	drive "FAKE_RESULTS=$T/results FAKE_FAIL_STEP=tools" "$1" tahoe-base "$T/outs"
	s7=$rc
	: > "$T/calls"
	drive "FAKE_RESULTS=$T/results FAKE_PING=0" "$1" tahoe-base "$T/outs"
	s8="$rc $(called 'system-settings.sh setup' && echo ran || echo stopped)"
	with_arm quarantine "$qfloor"
	drive "FAKE_RESULTS=$T/results FAKE_OUT_line=$T/line-holds.txt" "$1" tahoe-base "$T/outs"
	s9=$rc
	with_arm quarantine $((qfloor - 1))
	drive "FAKE_RESULTS=$T/results FAKE_OUT_line=$T/line-holds.txt" "$1" tahoe-base "$T/outs"
	s10=$rc
	with_arm quarantine "$qfloor"
	drive "FAKE_RESULTS=$T/results FAKE_OUT_line=$T/line-holds.txt FAKE_FAIL_STEP=quarantine" "$1" tahoe-base "$T/outs"
	s13="$rc $(grep -c '^FAIL: the quarantine arm ended with status 1 before it finished' "$T/outs/results.txt")"
	all_pass $((floor - 1))
	drive "FAKE_RESULTS=$T/results FAKE_OUT_line=$T/line-skips.txt" "$1" tahoe-base "$T/outs"
	s14="$rc $(grep -c '^note: 1 of the 1 conditional arms were skipped' "$T/outs/results.txt")"
	# Passes short of the base floor are not made up by an arm's, and an arm short
	# of its own floor is not made up by the base's.
	all_pass $((floor - 4))
	w=0
	while [ "$w" -lt "$qfloor" ]; do
		echo "pass: quarantine: case $w" >> "$T/results"
		w=$((w + 1))
	done
	drive "FAKE_RESULTS=$T/results FAKE_OUT_line=$T/line-holds.txt" "$1" tahoe-base "$T/outs"
	s15=$rc
	all_pass $((floor + 3))
	w=0
	while [ "$w" -lt $((qfloor - 1)) ]; do
		echo "pass: quarantine: case $w" >> "$T/results"
		w=$((w + 1))
	done
	drive "FAKE_RESULTS=$T/results FAKE_OUT_line=$T/line-holds.txt" "$1" tahoe-base "$T/outs"
	s16="$rc $(grep -c '^FAIL: the quarantine arm, which runs because' "$T/outs/results.txt")"
}
right=$(scenarios "$driver")
[ "$right" = "0 1 1 | 1 stopped | 1 stopped | 1 | 1 | 1 stopped | 0 1 | 1 1 | 0 1 | 1 1 1" ] && pass "the driver meets its scenarios as it should: the eight, the quarantine arm at its floor and one below, an arm that ends with a status, the arm skipped and said, a short base not made up by an arm and a short arm not made up by the base: $right" || fail "the driver's scenarios: $right"
drivercaught() {
	dc_name=$1
	if mutate "$driver" "$T/mutant-driver.sh"; then
		# The mutant keeps the library beside it, as the driver reads it.
		cp "$here/check-lib.sh" "$T/check-lib.sh"
		mkdir -p "$T/mutant" && cp "$T/mutant-driver.sh" "$T/mutant/system-settings-check.sh" && cp "$here/check-lib.sh" "$T/mutant/check-lib.sh"
		dc_got=$(scenarios "$T/mutant/system-settings-check.sh")
		[ "$dc_got" != "$right" ] && pass "driver mutant $dc_name: caught ($dc_got)" || fail "driver mutant $dc_name: not caught"
	else
		fail "driver mutant $dc_name: its text is not in the driver exactly once"
	fi
}
drivercaught "the freshness check is not made" << 'EOF'
check_fresh R-037
===
true
EOF
drivercaught "no floor" << 'EOF'
check_summary "What a session may change of the machine's own settings" "$run_floor"
===
check_summary "What a session may change of the machine's own settings" 0
EOF
drivercaught "the base floor only" << 'EOF'
check_summary "What a session may change of the machine's own settings" "$run_floor"
===
check_summary "What a session may change of the machine's own settings" "$FLOOR"
EOF
drivercaught "an arm that ends with a status is not said" << 'EOF'
		echo "FAIL: the $arm arm ended with status $arm_rc before it finished: $(tail -n 1 "$out/$arm.txt" | cut -c 1-200)" >> "$out/driver-lines.txt"
===
		true
EOF
drivercaught "the quarantine arm is counted though its precondition does not hold" << 'EOF'
if grep -q "^pass: line: guardd's start line names NOTIFY_DELETEEXTATTR once$" "$out/line.txt"; then
===
if true; then
EOF
drivercaught "the quarantine arm is not held to its floor" << 'EOF'
	if [ "${af_n:-0}" -lt "$3" ]; then
===
	if false; then
EOF
drivercaught "the skipped arms are not counted" << 'EOF'
echo "note: $skipped of the 1 conditional arms were skipped;
===
echo "note: no conditional arm was skipped;
EOF
drivercaught "a run's own failure is not kept" << 'EOF'
	g "sh $guest/system-settings.sh $arm" > "$out/$arm.txt" 2>&1 || arm_rc=$?
===
	g "sh $guest/system-settings.sh $arm" > "$out/$arm.txt" 2>&1 || true
EOF
drivercaught "the uninstall's leavings are let be" << 'EOF'
	echo "FAIL: the uninstall left something: $(grep '^left:' "$out/uninstall.txt" | head -n 1)" >> "$out/results.txt"
	status=1
===
	echo "pass: the uninstall left nothing" >> "$out/results.txt"
EOF
drivercaught "the containment check is not made" << 'EOF'
check_contained
===
true
EOF

# The driver's traps, run: killed by TERM, INT or HUP in the middle of its run,
# in dash where the host has it, it calls its guest's clean step, and uninstalls Guard, goes no further.
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed by TERM, INT or HUP mid-run, calls its guest's clean step, and uninstalls Guard and goes no further" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"
trapcaught "$driver" "the trap on exit is gone" << 'EOF'
trap cleanup EXIT
===
true
EOF
trapcaught "$driver" "the trap on a signal is gone" << 'EOF'
trap 'exit 130' INT TERM HUP
===
true
EOF
trapcaught "$driver" "the guest's clean step is not called on exit" << 'EOF'
		g "sh $guest/system-settings.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
===
	true
EOF

# What restore_found puts back, with the state each setting was found in kept
# at setup, run over stand-in commands that log what they are asked: the
# firewall's stealth mode and state, the packet filter, assessment, the
# variable and the certificate, each as found, in whichever way each was found.
awk '/^found\(\) \{/ {f = 1} /^other_of\(\) \{/ {f = 0} /^restore_found\(\) \{/ {f = 1} f {print} f && /^}/ && /^}/ {if (++n == 2) exit}' "$guest" > "$T/restore.sh"
restorelog() {
	# restorelog FILE STEALTH GLOBAL PF SPCTL: what the restore asked of the machine.
	rl_dir="$T/restoretest"
	mkdir -p "$rl_dir"
	echo "$3" > "$rl_dir/found-global"
	echo "$2" > "$rl_dir/found-stealth"
	echo "$4" > "$rl_dir/found-pf"
	echo "$5" > "$rl_dir/found-spctl"
	: > "$T/restore.log"
	(
		base="$rl_dir"
		alf=/alf
		keychain=/kc
		cert="$rl_dir/cert.pem"
		sudo() { echo "sudo $*" >> "$T/restore.log"; }
		# shellcheck disable=SC1090 # the function under test.
		. "$1"
		restore_found
		/usr/bin/true
	) > /dev/null 2>&1
	tr '\n' ';' < "$T/restore.log"
}
restoreunmet() {
	ru_bad=0
	ru_log=$(restorelog "$1" on off Enabled disabled)
	for want in "sudo -n /alf --setstealthmode on" "sudo -n /alf --setglobalstate off" "sudo -n /sbin/pfctl -e" "sudo -n /usr/sbin/spctl --global-disable" "sudo -n /usr/sbin/nvram -d guard-settings-check" "sudo -n /usr/bin/security remove-trusted-cert -d $T/restoretest/cert.pem" "sudo -n /usr/bin/security delete-certificate -c guard-settings-check /kc"; do
		case $ru_log in *"$want;"*) ;; *) ru_bad=$((ru_bad + 1)) ;; esac
	done
	ru_log=$(restorelog "$1" off on Disabled enabled)
	for want in "sudo -n /alf --setstealthmode off" "sudo -n /alf --setglobalstate on" "sudo -n /sbin/pfctl -d" "sudo -n /usr/sbin/spctl --global-enable"; do
		case $ru_log in *"$want;"*) ;; *) ru_bad=$((ru_bad + 1)) ;; esac
	done
	echo "$ru_bad"
}
[ -s "$T/restore.sh" ] && [ "$(restoreunmet "$T/restore.sh")" = 0 ] && pass "restore_found puts the firewall's stealth mode and state, the packet filter, assessment, the variable and the certificate back as each was found, either way round" || fail "restore_found: $(restoreunmet "$T/restore.sh") of eleven unmet"
restorecaught() {
	rc_name=$1
	if mutate "$T/restore.sh" "$T/mutant-restore.sh"; then
		[ "$(restoreunmet "$T/mutant-restore.sh")" != 0 ] && pass "restore mutant $rc_name: caught" || fail "restore mutant $rc_name: not caught"
	else
		fail "restore mutant $rc_name: its text is not in the function exactly once"
	fi
}
restorecaught "the packet filter is put back the wrong way" << 'EOF'
	Enabled) sudo -n /sbin/pfctl -e > /dev/null 2>&1 ;;
===
	Enabled) sudo -n /sbin/pfctl -d > /dev/null 2>&1 ;;
EOF
restorecaught "assessment is not put back" << 'EOF'
	enabled) sudo -n /usr/sbin/spctl --global-enable > /dev/null 2>&1 ;;
===
	enabled) true ;;
EOF
restorecaught "the stealth mode is put back to the other" << 'EOF'
	[ -n "$st" ] && sudo -n "$alf" --setstealthmode "$st" > /dev/null 2>&1
===
	[ -n "$st" ] && sudo -n "$alf" --setstealthmode "$(other_of "$st")" > /dev/null 2>&1
EOF
restorecaught "the certificate is left in the keychain" << 'EOF'
	sudo -n /usr/bin/security delete-certificate -c guard-settings-check "$keychain" > /dev/null 2>&1
===
	true
EOF

done_with
