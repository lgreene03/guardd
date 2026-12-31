#!/bin/sh
# Host test of the early case of the handover check (scripts/vm/guest/early.sh)
# and of the helpers it waits and signals with (guest/wait.sh, guest/signal.pl),
# with a stand-in for everything else it asks of the guest. It runs on the host
# with no VM and no guardd; the stand-ins only record what they were called
# with, in a folder of this test's own, which is removed by name at the end.
# What it shows is the order of the case's steps: slot a's daemon is put back
# only once the attempt's probes have ended and been judged, on every way the
# case ends; that each attempt has probes and a folder of its own; that a late
# order is retried and an early one carried on from; that a delay is refused
# unless it is a positive whole number and fails the case if the first attempt
# did not come out late; that the signaller and the case wait to one deadline;
# and each way the case fails. The deadline helpers and the signaller are run
# for real, with a process of this test's own as the shadow, and the host
# check's refusal of a bad HANDOVER_EARLY_LATE is run before it reaches a VM.
# What it does not show: the guest's own helpers that the case replaces here
# (the words it looks for in the shadow's log, the shadow's start, the probes,
# the restart of slot a's daemon), the signaller run as root through sudo, and
# anything about guardd; only a run in a VM shows those.
#
# Usage: sh scripts/vm/test-handover-early.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
case_file=$here/guest/early.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-handover-early.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-handover-early: mktemp gave no absolute path" >&2; exit 1 ;; esac
tp=""
sigpids=""
cleanup() {
	[ -z "$tp" ] || kill "$tp" 2> /dev/null
	for sp in $sigpids; do
		kill "$sp" 2> /dev/null
	done
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

[ -f "$case_file" ] || {
	fail "early.sh is not beside this test, at $case_file"
	exit 1
}
for helper in wait.sh signal.pl; do
	[ -f "$here/guest/$helper" ] || {
		fail "$helper is not beside early.sh, at $here/guest/$helper"
		exit 1
	}
done

# run KINDS [DELAY]: the case, in a shell of its own, each attempt being of the
# kind KINDS names in order, the last one's for any after it: early, late, slow
# (late, and the handover does not end), takenfirst (a taken line with no ready
# line before it), both, neither (settled by neither line), nosignalready
# (neither, and no signal was sent), notready, nosignal (no ready line, and no
# signal was sent) or unsure (no ready line, and the signaller has not ended).
# DELAY is what early_case is given. Writes its calls to T/calls and what it
# said to T/said, and gives its exit.
run() {
	: > "$T/calls"
	: > "$T/said"
	: > "$T/violations"
	: > "$T/waits"
	rm -f -- "$T/mono"
	rm -r -f -- "${T:?}/work"
	mkdir -p "$T/work"
	(
		KINDS="$1"
		export KINDS
		R="$T/work"
		err="$T/work/guardd.err"
		EARLY_TRIES=5
		EARLY_WAIT=30
		EARLY_GRACE=3
		EARLY_SETTLE=${TEST_SETTLE:-5}
		EARLY_MARGIN=2
		status=0
		e_attempts_seen=0
		running=no
		resets=0
		call() { echo "$*" >> "$T/calls"; }
		say() { echo "$*" >> "$T/said"; }
		pass() { say "pass: $*"; }
		fail() {
			say "FAIL: $*"
			status=1
		}
		note() { say "note: $*"; }
		sleep() { call "sleep $*"; }
		sudo() { :; }
		# A clock that moves on at each reading, so that a deadline read twice differs.
		mono_after() {
			m_n="$(cat "$T/mono" 2> /dev/null || echo 0)"
			echo $((m_n + 1)) > "$T/mono"
			echo $((1000 + m_n * 100 + $1))
		}
		mono_plus() { echo $(($1 + $2)); }
		# What the case waits for is judged once, and what it came to is kept.
		wait_by() {
			w_by="$1"
			shift
			"$@"
			w_rc=$?
			call "wait_by $w_by $w_rc"
			return "$w_rc"
		}
		wait_until() {
			echo "$1 $2" >> "$T/waits"
			shift
			"$@"
		}
		kind() {
			k_i=0
			for k_w in $KINDS; do
				k_i=$((k_i + 1))
				[ "$k_i" -lt "$e_attempts_seen" ] || { echo "$k_w"; return; }
			done
		}
		need_slot_a() { call need_slot_a; }
		a_pid() { echo 100; }
		status_of() { echo "100 enforce run-$resets"; }
		probes_start() {
			call "probes_start $*"
			[ "$running" = no ] || echo "probes_start while probes run" >> "$T/violations"
			running=yes
			d="$R/${2:-$1}"
			mkdir -p "$d"
		}
		probes_end() {
			call probes_end
			running=no
		}
		probes_judge() {
			call "probes_judge $d"
			[ "$running" = no ] || echo "probes_judge while probes run" >> "$T/violations"
		}
		reset_a() {
			call reset_a
			[ "$running" = no ] || echo "reset_a while probes run" >> "$T/violations"
			resets=$((resets + 1))
		}
		places() { :; }
		pendings() { :; }
		lines_of() { echo 7; }
		mark_event() { call "mark_event $1"; }
		spawn_shadow_early() {
			e_attempts_seen=$((e_attempts_seen + 1))
			call "spawn_shadow_early $1 $2 $3"
			bd="$R/shadow"
			mkdir -p "$bd"
		}
		early_signal_state() {
			case "$(kind)" in
			nosignal | nosignalready) echo none ;;
			unsure) ;;
			*) echo sent ;;
			esac
		}
		shadow_promotable() {
			case "$(kind)" in
			notready | nosignal | unsure) return 1 ;;
			*) return 0 ;;
			esac
		}
		order_settled() { shadow_dropped || shadow_taken; }
		shadow_dropped() { case "$(kind)" in early | both) return 0 ;; *) return 1 ;; esac; }
		shadow_taken() { case "$(kind)" in late | slow | takenfirst | both) return 0 ;; *) return 1 ;; esac; }
		shadow_taken_after_ready() { case "$(kind)" in late | slow) return 0 ;; *) return 1 ;; esac; }
		handed_over() {
			call "handed_over $a_mark"
			[ "$(kind)" != slow ]
		}
		stop_shadow() { call stop_shadow; }
		ready_line_ok() { call ready_line_ok; }
		dropped_before_ready() { call dropped_before_ready; }
		not_promoted() { call "not_promoted $1"; }
		shadow_shape() { call shadow_shape; }
		promote_and_judge() { call "promote_and_judge $a_run"; }
		explicit_reads() { call "explicit_reads $1"; }
		# shellcheck disable=SC1090
		. "$case_file"
		# The case's own stop of the signaller is run for real below; here it is recorded.
		stop_signaller() { call "stop_signaller $1"; }
		early_case "${2:-}"
	) > /dev/null 2>&1
	echo $? > "$T/exit"
}

calls_are() {
	[ "$(cat "$T/calls")" = "$1" ]
}
said_has() { grep -q -F -- "$1" "$T/said"; }
count_calls() { grep -c -F -- "$1" "$T/calls"; }
no_violations() { [ ! -s "$T/violations" ]; }
nl='
'
exit_is() { [ "$(cat "$T/exit")" = "$1" ]; }

W=$T/work

# The whole of a first attempt that is early, in order: one set of probes, the
# order dropped, nothing promoted for the 4 s, a second order that promotes,
# and slot a's daemon put back once, after the probes have ended and been
# judged.
early_calls="need_slot_a
probes_start early early-1
mark_event shadow-starting
spawn_shadow_early early 0 1030
wait_by 1033 0
mark_event shadow-ready
ready_line_ok
dropped_before_ready
sleep 4
not_promoted 7
shadow_shape
promote_and_judge run-0
explicit_reads after the second order
sleep 5
probes_end
probes_judge $W/early-1
stop_signaller $W/shadow/b.err.pid
reset_a"
run "early"
if exit_is 0 && no_violations && calls_are "$early_calls"; then
	pass "an early first attempt: every step in its order, one set of probes in early-1, slot a's daemon put back once after the probes were judged"
else
	fail "an early first attempt did not go as it should (exit $(cat "$T/exit")): $(tr '\n' '|' < "$T/calls") $(tr '\n' '|' < "$T/violations")"
fi

# A late first attempt, then an early one: the handover is waited for, a pause
# follows it, the probes of the first are ended, judged and only then is slot
# a's daemon put back, and the second has probes, a signaller and a run of
# slot a's daemon of its own.
run "late early"
late_calls="need_slot_a
probes_start early early-1
mark_event shadow-starting
spawn_shadow_early early 0 1030
wait_by 1033 0
mark_event shadow-ready
handed_over 7
stop_signaller $W/shadow/b.err.pid
sleep 3
probes_end
probes_judge $W/early-1
reset_a
probes_start early early-2
mark_event shadow-starting
spawn_shadow_early early 0 1130
wait_by 1133 0
mark_event shadow-ready
ready_line_ok
dropped_before_ready
sleep 4
not_promoted 7
shadow_shape
promote_and_judge run-1
explicit_reads after the second order
sleep 5
probes_end
probes_judge $W/early-2
stop_signaller $W/shadow/b.err.pid
reset_a"
if exit_is 0 && no_violations && calls_are "$late_calls"; then
	pass "a late first attempt then an early one: the handover waited for, 3 s, the probes ended and judged, slot a's daemon put back, and the second attempt judged against the new run"
else
	fail "late then early (exit $(cat "$T/exit")): $(tr '\n' '|' < "$T/calls") $(tr '\n' '|' < "$T/violations")"
fi
said_has "note: early: attempt 1 of 5: the shadow's log places the order after its ready line" && pass "a late attempt is noted" || fail "a late attempt was not noted"
said_has "pass: early: attempt 1 came out late" && fail "no delay was asked for, and a late first attempt was said to be as asked" || pass "with no delay a late first attempt is not said to be as asked"

# The signaller and the case wait to one deadline: the case's is the signaller's
# and the grace, from one reading of the clock.
run "early"
sig_deadline=$(sed -n 's/^spawn_shadow_early early 0 //p' "$T/calls")
case_deadline=$(sed -n 's/^wait_by \([0-9]*\) .*/\1/p' "$T/calls")
[ "$sig_deadline" = 1030 ] && [ "$case_deadline" = 1033 ] && pass "the signaller's deadline and the case's are from one reading of the clock, the case's the grace later" || fail "deadlines: the signaller's $sig_deadline, the case's $case_deadline"

# The late path run on purpose: the first signal is delayed, the later ones
# not, and the first attempt is shown to have come out late.
run "late early" 2
if exit_is 0 && no_violations && grep -q '^spawn_shadow_early early 2 1030$' "$T/calls" && grep -q '^spawn_shadow_early early 0 1130$' "$T/calls" \
	&& said_has "pass: early: attempt 1 came out late, as the delay of 2 s asked"; then
	pass "with a delay the first signal is late by it and the next is not, and the first attempt's log is said to show it came out late"
else
	fail "the delay: exit $(cat "$T/exit"): $(grep '^spawn' "$T/calls" | tr '\n' '|') $(tr '\n' '|' < "$T/said")"
fi

# Only the first attempt is shown to have come out late as asked: a second late
# one is not, since no delay was asked for it.
run "late late early" 2
[ "$(grep -c -F 'came out late, as the delay' "$T/said")" = 1 ] && exit_is 0 && pass "with a delay only the first late attempt is said to be as asked" || fail "late late early with a delay: $(grep -c -F 'came out late, as the delay' "$T/said") lines say so, exit $(cat "$T/exit")"

# A delay was asked for and the first attempt was early: the retry path was not
# run, so the case fails, as it ends every way, with the guest put back.
delayed_calls="need_slot_a
probes_start early early-1
mark_event shadow-starting
spawn_shadow_early early 2 1030
wait_by 1033 0
mark_event shadow-ready"
tail_calls="
stop_signaller $W/shadow/b.err.pid
stop_shadow
probes_end
probes_judge $W/early-1
reset_a"
run "early" 2
if exit_is 1 && no_violations && calls_are "$delayed_calls$tail_calls" && said_has "the retry path was not run"; then
	pass "a delay asked for and the first attempt early: the case fails, saying the retry path was not run, and puts the guest back"
else
	fail "a delay and an early first attempt (exit $(cat "$T/exit")): $(tr '\n' '|' < "$T/calls") $(tr '\n' '|' < "$T/said")"
fi

# A delay that is not a positive whole number is refused, before anything is started.
for bad in 0 00 02 -1 1.5 x 2s; do
	run "early" "$bad"
	if exit_is 1 && calls_are "need_slot_a" && said_has "is not a positive whole number of seconds"; then
		pass "a delay of '$bad' is refused before anything is started"
	else
		fail "a delay of '$bad': exit $(cat "$T/exit"): $(tr '\n' '|' < "$T/calls") $(tr '\n' '|' < "$T/said")"
	fi
done

# A delay the case could not wait for is refused before anything is started,
# and the largest it can wait for is taken.
run "early" 4
if exit_is 1 && calls_are "need_slot_a" && said_has "is more than the 3 s that the case's wait of 5 s for the order allows"; then
	pass "a delay of 4 s, past the wait for the order less its margin, is refused before anything is started"
else
	fail "a delay of 4: exit $(cat "$T/exit"): $(tr '\n' '|' < "$T/calls") $(tr '\n' '|' < "$T/said")"
fi
run "late early" 3
exit_is 0 && no_violations && grep -q '^spawn_shadow_early early 3 1030$' "$T/calls" && pass "a delay of 3 s, the most the wait allows, is taken" || fail "a delay of 3: exit $(cat "$T/exit"): $(tr '\n' '|' < "$T/calls")"
# The waits are the constants': 5 s for the order to settle, 30 s for a handover.
run "late early"
grep -q '^5 order_settled$' "$T/waits" && grep -q '^30 handed_over$' "$T/waits" && [ "$(grep -c '^5 order_settled$' "$T/waits")" = 2 ] && pass "the case waits EARLY_SETTLE seconds for the order, each attempt" || fail "the waits: $(tr '\n' '|' < "$T/waits")"

# With another wait for the order, that is what is waited for, and the bound moves.
TEST_SETTLE=7
run "late early" 5
if exit_is 0 && grep -q '^7 order_settled$' "$T/waits" && grep -q '^spawn_shadow_early early 5 1030$' "$T/calls"; then
	pass "with EARLY_SETTLE=7 the case waits 7 s for the order and takes a delay of 5 s"
else
	fail "EARLY_SETTLE=7: exit $(cat "$T/exit"): $(tr '\n' '|' < "$T/waits") $(grep '^spawn' "$T/calls" | tr '\n' '|')"
fi
run "early" 6
exit_is 1 && calls_are "need_slot_a" && pass "with EARLY_SETTLE=7 a delay of 6 s is refused" || fail "EARLY_SETTLE=7, a delay of 6: exit $(cat "$T/exit")"
TEST_SETTLE=5

# Every attempt late: no early order was tested.
run "late late late late late"
if exit_is 1 && no_violations && said_has "FAIL: early: none of 5 attempts sent the order before the shadow said it was ready" \
	&& [ "$(count_calls probes_judge)" = 5 ] && [ "$(count_calls reset_a)" = 5 ] && [ "$(count_calls 'sleep 3')" = 5 ] && [ "$(count_calls stop_signaller)" = 5 ] && ! grep -q '^promote_and_judge' "$T/calls"; then
	pass "no attempt early in five: each attempt judged and put back, then the case fails and promotes nothing further"
else
	fail "five late attempts (exit $(cat "$T/exit")): $(tr '\n' '|' < "$T/said")"
fi

# Each way the case fails on its first attempt ends as every end does: the
# shadow ended, the probes ended and judged, slot a's daemon put back, once.
fails_with() {
	ff_kind="$1"
	ff_calls="$2"
	ff_said="$3"
	run "$ff_kind"
	if exit_is 1 && no_violations && calls_are "$ff_calls$tail_calls" && said_has "$ff_said"; then
		pass "$ff_kind: the case fails saying so, and ends the shadow, ends and judges the probes and puts slot a's daemon back"
	else
		fail "$ff_kind (exit $(cat "$T/exit")): $(tr '\n' '|' < "$T/calls") $(tr '\n' '|' < "$T/said") $(tr '\n' '|' < "$T/violations")"
	fi
}
# unready_calls WAITED: the calls up to the wait, which came to WAITED.
unready_calls() {
	printf '%s\n' "need_slot_a" "probes_start early early-1" "mark_event shadow-starting" "spawn_shadow_early early 0 1030" "wait_by 1033 $1"
}
ready_calls="$(unready_calls 0)
mark_event shadow-ready"
fails_with notready "$(unready_calls 1)" "the shadow did not say within 30 s that it can be promoted"
fails_with nosignal "$(unready_calls 0)" "no signal was sent, since the shadow's log never said it is a shadow within 30 s"
fails_with unsure "$(unready_calls 1)" "whether a signal was sent is not known"
fails_with neither "$ready_calls" "says neither that the order was dropped nor that it was taken"
fails_with nosignalready "$ready_calls" "no signal was sent: the shadow's log never said it is a shadow"
fails_with takenfirst "$ready_calls" "took an order before it said it can be promoted"
fails_with slow "$ready_calls
handed_over 7" "the handover did not end within 30 s"
run "notready"
said_has "no signal was sent" && fail "a shadow that was sent the signal and never said it is ready was said to have had none" || pass "a signal that was sent is not reported as unsent"
run "both"
if exit_is 1 && said_has "dropped the order and that it took one"; then
	pass "a log that says an order was dropped and taken fails the case"
else
	fail "both: exit $(cat "$T/exit"): $(tr '\n' '|' < "$T/said")"
fi

# The deadline helpers, run for real.
. "$here/guest/wait.sh"
limit() { /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' "$@"; }
hold() { limit 20 sh -c '. "$1"; shift; "$@"' sh "$here/guest/wait.sh" "$@"; }
hold wait_by "$(mono_after 5)" true
[ $? -eq 0 ] && pass "wait_by: a condition true at once is true" || fail "wait_by: a true condition gave $?"
dl=$(mono_after 1)
hold wait_by "$dl" false
rc=$?
mono_reached "$dl"
reached=$?
[ "$rc" -eq 1 ] && [ "$reached" -eq 0 ] && pass "wait_by: a condition never true gives up, and only once the deadline is reached" || fail "wait_by: a false condition gave $rc, the deadline reached gave $reached"
( sleep 0.6; : > "$T/flag" ) &
hold wait_by "$(mono_after 10)" test -e "$T/flag"
[ $? -eq 0 ] && pass "wait_by: a condition that becomes true is waited for" || fail "wait_by: a condition that became true gave $?"
wait
limit 20 sh -c '. "$1"; mono_reached() { return 2; }; wait_by "$(mono_after 600)" false' sh "$here/guest/wait.sh"
[ $? -eq 1 ] && pass "wait_by: a clock that cannot be read ends the wait" || fail "wait_by: an unreadable clock gave $?"
[ "$(mono_plus 1000.5 3)" = 1003.500 ] && pass "mono_plus adds" || fail "mono_plus: $(mono_plus 1000.5 3)"
first=$(mono_after 0)
second=$(mono_after 100)
/usr/bin/perl -e 'exit($ARGV[1] - $ARGV[0] > 99 && $ARGV[1] - $ARGV[0] < 110 ? 0 : 1)' "$first" "$second" && pass "mono_after is the clock's time and the seconds asked for" || fail "mono_after: $first then $second"

# The signaller, run for real with a process of this test's own as the shadow.
# await FILE SECONDS: FILE exists within SECONDS.
await() {
	aw_n=$(($2 * 10))
	while [ ! -e "$1" ]; do
		[ "$aw_n" -gt 0 ] || return 1
		sleep 0.1
		aw_n=$((aw_n - 1))
	done
}
shadow_log="$T/shadow.log"
declared="a shadow in slot b: no public socket is bound"
start_target() {
	rm -f -- "$T/got" "$T/target-ready" "$shadow_log" "$shadow_log.signal" "$shadow_log.pid"
	: > "$shadow_log"
	/usr/bin/perl -e '$SIG{USR1} = sub { open(my $f, ">", $ARGV[0]); close $f; exit 0 }; open(my $r, ">", $ARGV[1]); close $r; sleep 1 while 1' "$T/got" "$T/target-ready" &
	tp=$!
	await "$T/target-ready" 20
}
stop_target() {
	kill "$tp" 2> /dev/null
	wait "$tp" 2> /dev/null
	tp=""
}
# signal_log LOG PID DELAY DEADLINE: a signaller of its own, which the test ends with it.
signal_log() {
	/usr/bin/perl "$here/guest/signal.pl" "$2" "$1" "$declared" "$3" "$4" < /dev/null > /dev/null 2>&1 &
	sigpids="$sigpids $!"
}
signal() { signal_log "$shadow_log" "${3:-$tp}" "$1" "$2"; }

start_target
echo "$declared" >> "$shadow_log"
signal 0 "$(mono_after 20)"
if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = sent ] && await "$T/got" 5; then
	pass "signal.pl: a line already there is answered with the signal, and says sent"
else
	fail "signal.pl: a line there at the start: state '$(cat "$shadow_log.signal" 2> /dev/null)', signalled $([ -e "$T/got" ] && echo yes || echo no)"
fi
stop_target

start_target
signal 0 "$(mono_after 20)"
sleep 0.5
echo "an earlier line" >> "$shadow_log"
sleep 0.3
echo "$declared" >> "$shadow_log"
if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = sent ] && await "$T/got" 5; then
	pass "signal.pl: a line that comes later is waited for and answered with the signal"
else
	fail "signal.pl: a line that came later: state '$(cat "$shadow_log.signal" 2> /dev/null)', signalled $([ -e "$T/got" ] && echo yes || echo no)"
fi
stop_target

start_target
signal 0 "$(mono_after 20)"
sleep 0.5
printf 'a shadow in slot b: no pu' >> "$shadow_log"
sleep 0.5
printf 'blic socket is bound\n' >> "$shadow_log"
if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = sent ]; then
	pass "signal.pl: a line written in two parts is found"
else
	fail "signal.pl: a line written in two parts: state '$(cat "$shadow_log.signal" 2> /dev/null)'"
fi
stop_target

# More before the split than the line is long, so that what is carried over is
# cut to what could still begin it, and still holds the part of the line.
start_target
signal 0 "$(mono_after 20)"
sleep 0.5
printf '%0100d\na shadow in slot b: no pu' 7 >> "$shadow_log"
sleep 0.5
printf 'blic socket is bound\n' >> "$shadow_log"
if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = sent ] && await "$T/got" 5; then
	pass "signal.pl: a line split after more than its length of other text is found, and the window it carries is cut"
else
	fail "signal.pl: a line split after other text: state '$(cat "$shadow_log.signal" 2> /dev/null)'"
fi
stop_target

# The window at its narrowest: all but the last byte of the line is carried over.
start_target
signal 0 "$(mono_after 20)"
sleep 0.5
printf '%0100d\n%s' 7 "${declared%?}" >> "$shadow_log"
sleep 0.5
printf '%s\n' "${declared#"${declared%?}"}" >> "$shadow_log"
if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = sent ]; then
	pass "signal.pl: a line split before its last byte is found, so the window carried is the line's length less one"
else
	fail "signal.pl: a line split before its last byte: state '$(cat "$shadow_log.signal" 2> /dev/null)'"
fi
stop_target

# The log is not there yet, as when the shell has not made it: the signaller waits
# for it, to its deadline, and does not say none at once.
start_target
rm -f -- "$shadow_log"
signal 0 "$(mono_after 30)"
sleep 1.5
if [ ! -e "$shadow_log.signal" ] && kill -0 "$(cat "$shadow_log.pid" 2> /dev/null)" 2> /dev/null; then
	echo "$declared" > "$shadow_log"
	if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = sent ] && await "$T/got" 5; then
		pass "signal.pl: a log that is not there yet is waited for, and the line in it is answered"
	else
		fail "signal.pl: a log that came later: state '$(cat "$shadow_log.signal" 2> /dev/null)'"
	fi
else
	fail "signal.pl: with no log yet it ended after under 1.5 s: state '$(cat "$shadow_log.signal" 2> /dev/null)'"
fi
stop_target

# A log that never comes is waited for only to the deadline.
start_target
rm -f -- "$shadow_log"
dl=$(mono_after 2)
signal 0 "$dl"
if await "$shadow_log.signal" 15; then
	mono_reached "$dl"
	reached=$?
	[ "$(cat "$shadow_log.signal")" = none ] && [ "$reached" -eq 0 ] && [ ! -e "$T/got" ] && pass "signal.pl: a log that never comes is waited for to the deadline, and says none" || fail "signal.pl: no log: state '$(cat "$shadow_log.signal")', the deadline $([ "$reached" -eq 0 ] && echo reached || echo not reached)"
else
	fail "signal.pl: with no log it had not ended 15 s after a deadline 2 s away"
fi
stop_target

# It says its own process id, from its start.
start_target
echo "$declared" >> "$shadow_log"
signal 30 "$(mono_after 60)"
await "$shadow_log.pid" 5
sp="$(cat "$shadow_log.pid" 2> /dev/null)"
if [ -n "$sp" ] && ps -o command= -p "$sp" 2> /dev/null | grep -q -F signal.pl; then
	pass "signal.pl: its process id is in its pid file, and is its own"
else
	fail "signal.pl: the pid file says '$sp'"
fi
# stop_signaller, as the case runs it with sudo taken out: the one that is still a
# signaller ends, and a process a stale file names does not.
stop_signaller_here() (
	sudo() {
		shift
		"$@"
	}
	. "$here/guest/early.sh"
	"$@"
)
stop_signaller_here stop_signaller "$shadow_log.pid"
await_gone() {
	ag_n=30
	while kill -0 "$1" 2> /dev/null; do
		[ "$ag_n" -gt 0 ] || return 1
		sleep 0.1
		ag_n=$((ag_n - 1))
	done
}
if await_gone "$sp"; then
	pass "stop_signaller: the signaller its pid file names is ended, though it is asleep for its delay"
else
	fail "stop_signaller: the signaller $sp is still there"
fi
stop_target
/bin/sleep 30 &
other=$!
sigpids="$sigpids $other"
echo "$other" > "$T/stale.pid"
stop_signaller_here stop_signaller "$T/stale.pid"
sleep 0.3
kill -0 "$other" 2> /dev/null && pass "stop_signaller: a process that is not a signaller is left, as one a stale file names may be" || fail "stop_signaller: it ended $other, which is not a signaller"
printf 'x%s\n' "$other" > "$T/junk.pid"
stop_signaller_here stop_signaller "$T/junk.pid"
stop_signaller_here stop_signaller "$T/no-such.pid"
kill -0 "$other" 2> /dev/null && pass "stop_signaller: a file that holds no process id, or none, ends nothing" || fail "stop_signaller: it ended $other from a file that holds no process id"
kill "$other" 2> /dev/null
# stop_signallers: every pid file under a folder, however deep, as the clean step has it.
mkdir -p "$T/sigdir/early" "$T/sigdir/named/deeper"
start_target
for where in "$T/sigdir/early/b.err" "$T/sigdir/named/deeper/b.err"; do
	echo "$declared" > "$where"
	signal_log "$where" "$tp" 60 "$(mono_after 120)"
done
await "$T/sigdir/early/b.err.pid" 5
await "$T/sigdir/named/deeper/b.err.pid" 5
p1="$(cat "$T/sigdir/early/b.err.pid")"
p2="$(cat "$T/sigdir/named/deeper/b.err.pid")"
stop_signaller_here stop_signallers "$T/sigdir"
if await_gone "$p1" && await_gone "$p2"; then
	pass "stop_signallers: the signallers of every shadow's folder are ended"
else
	fail "stop_signallers: $p1 and $p2 are not both gone"
fi
stop_target

start_target
echo "$declared" >> "$shadow_log"
signal 3 "$(mono_after 30)"
sleep 0.3
if [ ! -e "$T/got" ] && [ ! -e "$shadow_log.signal" ] && await "$shadow_log.signal" 20 && [ "$(cat "$shadow_log.signal")" = sent ] && await "$T/got" 5; then
	pass "signal.pl: the signal comes after the delay, not before"
else
	fail "signal.pl: the delay: state '$(cat "$shadow_log.signal" 2> /dev/null)', signalled $([ -e "$T/got" ] && echo yes || echo no)"
fi
stop_target

start_target
dl=$(mono_after 2)
signal 0 "$dl"
if await "$shadow_log.signal" 15; then
	mono_reached "$dl"
	reached=$?
	if [ "$(cat "$shadow_log.signal")" = none ] && [ "$reached" -eq 0 ] && [ ! -e "$T/got" ]; then
		pass "signal.pl: with no line it gives up at the deadline, not before, sends nothing and says none"
	else
		fail "signal.pl: no line: state '$(cat "$shadow_log.signal")', the deadline $([ "$reached" -eq 0 ] && echo reached || echo not reached), signalled $([ -e "$T/got" ] && echo yes || echo no)"
	fi
else
	fail "signal.pl: with no line it had not given up 15 s after a deadline 2 s away"
fi
stop_target

start_target
signal 0 "$(mono_after 60)"
sleep 0.5
kill "$tp" 2> /dev/null
wait "$tp" 2> /dev/null
if await "$shadow_log.signal" 10 && [ "$(cat "$shadow_log.signal")" = none ]; then
	pass "signal.pl: a shadow that has ended is not waited on until the deadline: nothing is sent and it says none"
else
	fail "signal.pl: a shadow that ended: state '$(cat "$shadow_log.signal" 2> /dev/null)' within 10 s of a deadline 60 s away"
fi
tp=""

start_target
echo "$declared" >> "$shadow_log"
signal 3 "$(mono_after 30)"
sleep 0.5
kill "$tp" 2> /dev/null
wait "$tp" 2> /dev/null
if await "$shadow_log.signal" 20 && [ "$(cat "$shadow_log.signal")" = none ]; then
	pass "signal.pl: a shadow that ends during the delay is not said to have been sent the signal"
else
	fail "signal.pl: a shadow that ended during the delay: state '$(cat "$shadow_log.signal" 2> /dev/null)'"
fi
tp=""

# A process the signaller may not signal, launchd's, is alive for it: it waits
# for the line to the deadline. No line is ever written, so nothing is sent.
# Run as root every process may be signalled, so there is nothing to show then,
# and launchd is never given a signal.
if [ "$(id -u)" -ne 0 ]; then
	start_target
	dl=$(mono_after 2)
	signal 0 "$dl" 1
	if await "$shadow_log.signal" 15; then
		mono_reached "$dl"
		reached=$?
		if [ "$(cat "$shadow_log.signal")" = none ] && [ "$reached" -eq 0 ]; then
			pass "signal.pl: a process it may not signal is waited on until the deadline, not taken for ended"
		else
			fail "signal.pl: a process it may not signal: state '$(cat "$shadow_log.signal")', the deadline $([ "$reached" -eq 0 ] && echo reached || echo not reached)"
		fi
	else
		fail "signal.pl: a process it may not signal: no end within 15 s of a deadline 2 s away"
	fi
	stop_target
fi

# HANDOVER_EARLY_LATE is refused before anything runs unless it is a positive
# whole number, and a good one goes on to the first thing the check does.
mkdir -p "$T/bin"
printf '#!/bin/sh\necho "$*" >> "%s/tart-calls"\nexit 1\n' "$T" > "$T/bin/tart"
chmod 755 "$T/bin/tart"
for bad in 0 '' 02 -1 1.5 x '2 3' 2s; do
	: > "$T/tart-calls"
	HANDOVER_EARLY_LATE="$bad" PATH="$T/bin:$PATH" sh "$here/handover-check.sh" stand-in-vm "$T/out" > /dev/null 2> "$T/check-said"
	rc=$?
	if [ "$rc" -eq 2 ] && [ ! -s "$T/tart-calls" ] && grep -q "HANDOVER_EARLY_LATE must be a positive whole number" "$T/check-said"; then
		pass "HANDOVER_EARLY_LATE='$bad' is refused before any VM is asked for"
	else
		fail "HANDOVER_EARLY_LATE='$bad': exit $rc, tart calls: $(cat "$T/tart-calls")"
	fi
done
for large in 4 25 10000 99999999999999999999; do
	: > "$T/tart-calls"
	HANDOVER_EARLY_LATE="$large" PATH="$T/bin:$PATH" sh "$here/handover-check.sh" stand-in-vm "$T/out" > /dev/null 2> "$T/check-said"
	rc=$?
	if [ "$rc" -eq 2 ] && [ ! -s "$T/tart-calls" ] && grep -q "more than the 3 s that the case's wait of 5 s for the order allows" "$T/check-said"; then
		pass "HANDOVER_EARLY_LATE=$large, more than the case's wait for the order allows, is refused before any VM is asked for"
	else
		fail "HANDOVER_EARLY_LATE=$large: exit $rc, tart calls: $(cat "$T/tart-calls"), said: $(cat "$T/check-said")"
	fi
done
# The bound is the guest script's own constants': with others it moves, and with
# none that give one the value is refused.
mkdir -p "$T/chk2/guest"
cp "$here/handover-check.sh" "$T/chk2/handover-check.sh"
sed 's/^EARLY_SETTLE=5$/EARLY_SETTLE=9/' "$here/guest/handover.sh" > "$T/chk2/guest/handover.sh"
for edge in 7 8; do
	: > "$T/tart-calls"
	HANDOVER_EARLY_LATE="$edge" PATH="$T/bin:$PATH" sh "$T/chk2/handover-check.sh" stand-in-vm "$T/out" > /dev/null 2>&1
	rc=$?
	if { [ "$edge" = 7 ] && [ "$rc" -ne 2 ] && [ "$(cat "$T/tart-calls")" = "ip stand-in-vm" ]; } || { [ "$edge" = 8 ] && [ "$rc" -eq 2 ] && [ ! -s "$T/tart-calls" ]; }; then
		pass "with EARLY_SETTLE=9 in the guest script HANDOVER_EARLY_LATE=$edge is $([ "$edge" = 7 ] && echo taken || echo refused)"
	else
		fail "with EARLY_SETTLE=9, HANDOVER_EARLY_LATE=$edge: exit $rc, tart calls: $(cat "$T/tart-calls")"
	fi
done
sed 's/^EARLY_MARGIN=2$/EARLY_MARGIN=5/' "$here/guest/handover.sh" > "$T/chk2/guest/handover.sh"
: > "$T/tart-calls"
HANDOVER_EARLY_LATE=1 PATH="$T/bin:$PATH" sh "$T/chk2/handover-check.sh" stand-in-vm "$T/out" > /dev/null 2> "$T/check-said"
rc=$?
[ "$rc" -eq 2 ] && [ ! -s "$T/tart-calls" ] && grep -q "do not give a bound" "$T/check-said" && pass "constants that leave no wait for the order refuse every delay" || fail "a margin as large as the wait: exit $rc, said: $(cat "$T/check-said")"
for good in 1 2 3; do
	: > "$T/tart-calls"
	HANDOVER_EARLY_LATE="$good" PATH="$T/bin:$PATH" sh "$here/handover-check.sh" stand-in-vm "$T/out" > /dev/null 2>&1
	rc=$?
	if [ "$rc" -ne 2 ] && [ "$(cat "$T/tart-calls")" = "ip stand-in-vm" ]; then
		pass "HANDOVER_EARLY_LATE=$good is taken, and the check goes on to its VM"
	else
		fail "HANDOVER_EARLY_LATE=$good: exit $rc, tart calls: $(cat "$T/tart-calls")"
	fi
done
: > "$T/tart-calls"
env -u HANDOVER_EARLY_LATE PATH="$T/bin:$PATH" sh "$here/handover-check.sh" stand-in-vm "$T/out" > /dev/null 2>&1
rc=$?
[ "$rc" -ne 2 ] && [ "$(cat "$T/tart-calls")" = "ip stand-in-vm" ] && pass "with HANDOVER_EARLY_LATE unset the check goes on to its VM" || fail "HANDOVER_EARLY_LATE unset: exit $rc, tart calls: $(cat "$T/tart-calls")"

# The whole check against a stand-in VM that answers every step and passes it:
# the number, if one is given, is what the guest's early step is asked with.
mkdir -p "$T/chk/guest"
cp "$here/handover-check.sh" "$T/chk/handover-check.sh"
cp "$here/guest/handover.sh" "$T/chk/guest/handover.sh"
printf '#!/bin/sh\nexit 0\n' > "$T/chk/sync.sh"
printf '#!/bin/sh\necho 127.0.0.1\n' > "$T/bin/tart"
printf '#!/bin/sh\nfor a; do last=$a; done\necho "$last" >> "%s/ssh-calls"\ncase $last in *"ping -c 2"*) exit 1 ;; esac\nexit 0\n' "$T" > "$T/bin/ssh"
chmod 755 "$T/bin/tart" "$T/bin/ssh" "$T/chk/sync.sh"
early_asked() {
	: > "$T/ssh-calls"
	env "$@" PATH="$T/bin:$PATH" HOME="$T/home" sh "$T/chk/handover-check.sh" stand-in-vm "$T/out2" > /dev/null 2>&1
	grep -o 'handover.sh early.*$' "$T/ssh-calls"
}
[ "$(early_asked HANDOVER_EARLY_LATE=3)" = "handover.sh early 3" ] && pass "HANDOVER_EARLY_LATE=3 is what the guest's early step is asked with" || fail "the early step with HANDOVER_EARLY_LATE=3: $(early_asked HANDOVER_EARLY_LATE=3)"
[ "$(early_asked -u HANDOVER_EARLY_LATE)" = "handover.sh early" ] && pass "with HANDOVER_EARLY_LATE unset the guest's early step is asked with no delay" || fail "the early step with none: $(early_asked -u HANDOVER_EARLY_LATE)"

# The owner and mode of the decision logs, as the check reads them: sudo taken
# out, and the owner the test's own, since the files are made here.
. "$here/guest/modes.sh"
sudo() {
	shift
	"$@"
}
me="$(id -un)"
mkdir -p "$T/logs"
for f in decisions.jsonl pending-a pending-b; do
	: > "$T/logs/$f"
	chmod 600 "$T/logs/$f"
done
if modes_ok "$me" 600 "$T/logs/decisions.jsonl" "$T/logs/pending-a" "$T/logs/pending-b"; then
	pass "modes_ok: files of the owner's with the mode are as they should be"
else
	fail "modes_ok: good files: $modes_bad"
fi
chmod 644 "$T/logs/pending-a"
if ! modes_ok "$me" 600 "$T/logs/decisions.jsonl" "$T/logs/pending-a" "$T/logs/pending-b" && [ "$modes_bad" = " pending-a: $me 644;" ]; then
	pass "modes_ok: a file with another mode is named, with the mode it has, and the others are not"
else
	fail "modes_ok: one wrong mode: ok? bad '$modes_bad'"
fi
if ! modes_ok "$me" 600 "$T/logs/no-such-file" && [ "$modes_bad" = " no-such-file: not there;" ]; then
	pass "modes_ok: a file that is not there is named as that"
else
	fail "modes_ok: a missing file: '$modes_bad'"
fi
if [ "$(id -u)" -ne 0 ]; then
	if ! modes_ok root 600 "$T/logs/pending-b" && [ "$modes_bad" = " pending-b: $me 600;" ]; then
		pass "modes_ok: a file of another owner's is named, though its mode is right"
	else
		fail "modes_ok: another owner: '$modes_bad'"
	fi
fi
chmod 600 "$T/logs/pending-a"
chmod 640 "$T/logs/pending-b"
if ! modes_ok "$me" 600 "$T/logs/pending-b" && modes_ok "$me" 600 "$T/logs/pending-a" && [ -z "$modes_bad" ]; then
	pass "modes_ok: the list of what is wrong is made new each time it is asked"
else
	fail "modes_ok: a later call carries what an earlier one found: '$modes_bad'"
fi
unset -f sudo
# The guest script asks it of the files a handover leaves, where the check reads
# them, and makes the shadow's log before it forks and ends its signallers.
fn_body() { awk -v f="$1" '$0 ~ "^" f "\\(\\) \\{" { p = 1 } p { print } p && /^}/ { exit }' "$here/guest/handover.sh"; }
fn_body promote_and_judge | grep -q -F 'modes_ok root 600 "$dlog" "$logs/$h_new" "$logs/decisions.jsonl.pending-$a_run-a"' && pass "handover.sh: promote_and_judge reads the modes of the decision log and both pending files" || fail "handover.sh: promote_and_judge does not read the modes of the three logs"
fn_body shadow_shape | grep -q -F 'modes_ok root 600 "$logs/$h_new"' && pass "handover.sh: shadow_shape reads the mode of the shadow's pending file" || fail "handover.sh: shadow_shape does not read the mode of the shadow's pending file"
spawn_body="$(fn_body spawn_shadow_early)"
printf '%s\n' "$spawn_body" | awk '/: > "\$3"/ { made = NR } /nohup/ { forked = NR } END { exit !(made && forked && made < forked) }' && pass "handover.sh: the shadow's log is made before the shadow and the signaller are forked" || fail "handover.sh: the log is not made before the fork"
clean_body="$(awk '/^clean\)/ { p = 1 } p { print } p && /^\t;;/ { exit }' "$here/guest/handover.sh")"
printf '%s\n' "$clean_body" | awk '/stop_signallers "\$S"/ { if (!stopped) stopped = NR } /rm -rf "\$S"/ { if (!removed) removed = NR } END { exit !(stopped && removed && stopped < removed) }' && pass "handover.sh: clean ends the signallers before it removes the folder their pid files are in" || fail "handover.sh: clean does not end the signallers first"

echo "test-handover-early: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
