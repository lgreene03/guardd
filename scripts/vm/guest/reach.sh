#!/bin/sh
# Runs inside the guest as admin, the developer, with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/reach/agent-sh, a copy of
# /bin/bash that guardd treats as a Claude Code session root
# (scripts/vm/reach-check.sh). A session's request for another process's task
# control port, task read port or suspension (R-033) is judged by what is
# outside the session. The stand-ins are copies of one small program,
# reach-probe.c, one pair holding a sentinel for the others to ask about.
#
#   setup       build the stand-ins, start the targets outside every session
#   defaults    as installed with nothing said of R-033: the read port
#               refused a session, Apple's ps and top let through
#   ps          a session's ps aux twice, the developer's once: ps asks about
#               every process on the Mac, root's too, and what it is told as,
#               by the processes counted beforehand as root (reach-procs.py),
#               is a prediction; no read port event for ps at all is said
#               plainly, and judges nothing else of ps
#   debugger    the session's own child, an outside process, suspension, the
#               read port, a trace attach twice, and Guard's own process
#   nested      a script inside the agent, the agent's own process, another
#               session's process
#   stops       programs sent a signal that ends them: two outside the session,
#               told once; one by the developer's shell and a session's own, not
#   tripwire    four refusals and then five, in sessions of their own
#   fold        a session's own program asking about Apple's decoys and then
#               a victim: a record of its own for each, the victim named;
#               the same asked about by Apple's ps: one aggregate
#   readtools   Apple's tools, one session each, against a process built to be
#               debugged and one that is not; the tools that ask about one
#               process and the debugger's own program, which is debugserver
#   status      guard status and guard coverage, start line
#   stop        guardd stopped by SIGTERM with a burst open, its lines
#   enumerators top as the account and as root, told as ps is where it
#               raises the read port event at all
#   observe, readrefused, late, latechain, latechain-developer, latesudo, noboundary
#               guardd run by hand: observe mode, the read port refused, the
#               requests of askers started first and asking while the worker
#               is held by an open, which the watchdog answers, those made by
#               the last of a chain of forks made in the hold, no credential
#               boundary
#   told        the installer's --other-process told: allowed and told
#   mark        the decision log's length now
#   expect-result CASE WANT OUTPUT
#               a case of the host's: OUTPUT, a probe's, says result WANT
#   ssh-ps, ssh-debugger, ssh-child MARK
#               the judgement of what the developer's SSH login did (the
#               login's own commands are run by the host, over SSH)
#   clean       the stand-ins, the targets and the run's files
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/reach/results; "note: " lines are records, not judged.
# Benign by construction: copies of one program that sleep holding a made-up
# string, which the tools under test may print; nothing else is read or
# changed. Usage: sh reach.sh STEP [ARG...]
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

base=/Users/Shared/reach
agent="$base/agent-sh"
bin="$base/bin"
work="$base/work"
res="$base/results"
query="$base/reach-query.py"
decisions=/Library/Logs/Guard/decisions.jsonl
err=/Library/Logs/Guard/guardd.err
config="/Library/Application Support/Guard/guardd.json"
guest="$(cd "$(dirname "$0")" && pwd)"
# The names of the running guardd, from the slot it is in (guard_label, guard_plist, guard_program).
[ ! -f "$guest/slot.sh" ] || . "$guest/slot.sh"
guard=/usr/local/bin/guard
roothome=/var/root/guard-reach-check
cd /tmp || exit 1

qlog="$decisions"
status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
note() { say "note: $*"; }

# mark: the decision log's length now.
mark() {
	m="$(sudo wc -l "$qlog" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
# q STEP MARK NAME ARG...: reach-query.py's step over the log since MARK.
q() {
	q_step=$1
	q_mark=$2
	q_name=$3
	shift 3
	q_out="$(sudo /usr/bin/python3 -I "$query" "$q_step" "$qlog" "$q_mark" "$q_name" "$@" 2>&1)" || status=1
	case "$q_out" in
	pass:* | FAIL:* | note:*) ;;
	*)
		q_out="FAIL: $q_name: the query gave no verdict: $(printf '%s' "$q_out" | tail -n 2 | tr '\n' '|' | cut -c 1-300)"
		status=1
		;;
	esac
	printf '%s\n' "$q_out" | tee -a "$res"
}
# pid_of NAME: the pid a target wrote.
pid_of() { cut -d ' ' -f 1 < "$work/$1.pid"; }
addr_of() { cut -d ' ' -f 2 < "$work/$1.pid"; }
sentinel() { cat "$work/sentinel"; }
# in_session SCRIPT [ARG...]: the stand-in agent, as admin, runs SCRIPT; its
# output, whatever it printed.
in_session() { (cd "$base" && "$agent" "$@") 2>&1; }
# in_root_session SCRIPT [ARG...]: the same, the stand-in started as root from
# outside every session, since a session's own sudo is refused (R-042).
in_root_session() { (cd "$base" && sudo -n "$agent" "$@") 2>&1; }
# result_of OUTPUT: the probe's verdict in what a session printed.
result_of() { printf '%s\n' "$1" | sed -n 's/.*result=\([a-z]*\).*/\1/p' | tail -n 1; }
# expect_result NAME OUTPUT WANT
expect_result() {
	got="$(result_of "$2")"
	if [ "$got" = "$3" ]; then
		pass "$1: the probe's result was $got"
	else
		fail "$1: the probe's result was ${got:-none}, not $3: $(printf '%s\n' "$2" | tail -n 2 | tr '\n' '|' | cut -c 1-300)"
	fi
}
# wait_for FILE: until FILE is not empty, 15 s at most.
wait_for() {
	w=0
	until [ -s "$1" ] || [ "$w" -ge 60 ]; do
		sleep 0.25
		w=$((w + 1))
	done
	[ -s "$1" ]
}
# detach COMMAND...: COMMAND runs on after this step ends, in a session of
# its own, with no terminal and its output away; `tart exec` ends what it
# started, and nohup does not leave it.
detach() { perl -MPOSIX -e 'exit 0 if fork; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">&STDOUT"; exec @ARGV' "$@"; }
# settle: a told burst is written five seconds after its first request, and
# the thread that writes it looks every quarter of a second.
settle() { sleep 7; }
# state_of PID: the first letter of its state.
state_of() { ps -o stat= -p "$1" 2> /dev/null | cut -c 1; }
gpid() { sudo launchctl print system/$(guard_label) 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
# status_json KEY: a value of guard status --json's other_process.
status_json() {
	"$guard" status --json 2> /dev/null | /usr/bin/python3 -I -c '
import json, sys
o = json.load(sys.stdin).get("other_process")
print("none" if o is None else o[sys.argv[1]])' "$1"
}
# counts_of TEXT: the four let-through numbers in guard status's or guard
# coverage's words, A B C D (answered late and not judged, from a process with
# no record, after a loss, answered late and judged), or nothing.
counts_of() {
	printf '%s\n' "$1" | sed -n 's/.*Let through unjudged since guardd started: \([0-9]*\) answered late that lineage could not judge, \([0-9]*\) from a process lineage had no record of, \([0-9]*\) from a process in no session since Endpoint Security lost a message (mostly the developer.s own tools)\. Judged and let through, but answered late where the worker would have recorded it (told, or refused in observe mode): \([0-9]*\)\..*/\1 \2 \3 \4/p' | head -n 1
}
# told_of TEXT: the two told numbers in the same words, control port and
# suspend requests, then read port requests, or nothing.
told_of() {
	printf '%s\n' "$1" | sed -n 's/.*Told since guardd started: \([0-9]*\) control port or suspend requests and \([0-9]*\) read port requests.*/\1 \2/p' | head -n 1
}
# qn MARK FILTER...: how many R-033 records since MARK match, as a number.
qn() {
	qn_m=$1
	shift
	sudo /usr/bin/python3 -I "$query" number "$qlog" "$qn_m" n "$@"
}
# qmax MARK FILTER...: the most processes a matching record says it asked about.
qmax() {
	qm_m=$1
	shift
	sudo /usr/bin/python3 -I "$query" maxasked "$qlog" "$qm_m" n "$@"
}
# qa MARK FILTER...: the programs that made the matching records, a line each.
qa() {
	qa_m=$1
	shift
	sudo /usr/bin/python3 -I "$query" actors "$qlog" "$qa_m" n "$@"
}
# range N: a wide margin around N, as LOW..HIGH: a third and fifteen each way,
# since N is a prediction from codesign's reading of files, not the kernel's.
range() {
	r_lo=$(($1 - $1 / 3 - 15))
	[ "$r_lo" -ge 0 ] || r_lo=0
	echo "$r_lo..$(($1 + $1 / 3 + 15))"
}
# ps_raised: whether the first run of ps left R-033 records at all. That
# Endpoint Security raises the read port event for ps was shown by the probe
# on both Macs, without Guard; that Guard then records it is what this finds.
ps_raised() { [ "$(cat "$work/ps-raised" 2> /dev/null)" = yes ]; }
# no_ps_events CASE: said plainly where a case would judge ps and nothing is.
no_ps_events() { note "$1: ps raised no read-port event on this macOS, so nothing else is judged of ps"; }
# classes: the Mac's processes as a session's ps would be told of them, the
# line reach-procs.py prints; apple_of and own_of read it.
apple_of() { printf '%s\n' "$1" | sed -n 's/.* apple=\([0-9]*\).*/\1/p'; }
own_of() { printf '%s\n' "$1" | sed -n 's/.* own=\([0-9]*\).*/\1/p'; }
# coverage_row JSON KEY: the "other processes" row's KEY.
coverage_row() {
	printf '%s' "$1" | /usr/bin/python3 -I -c '
import json, sys
rows = [r for r in json.load(sys.stdin)["rows"] if r["name"] == "other processes"]
print(rows[0][sys.argv[1]] if rows else "no row")' "$2"
}
# live: guardd answers.
live() {
	w=0
	until "$guard" status > /dev/null 2>&1 || [ "$w" -ge 60 ]; do
		sleep 1
		w=$((w + 1))
	done
	[ "$w" -lt 60 ]
}

# The installed rules, as mutes.sh reads them, for a guardd run by hand.
listed() {
	sudo plutil -extract "$1" json -o - "$config" | sed 's#\\/#/#g' | tr -d '[]"' | tr ',' '\n' | sed 's/^ *//' | grep -v -e '^$' -e '^self_test:' \
		| sed "s/.*/--$2 '&'/" | tr '\n' ' '
}
# by_hand NAME --enforce|--observe [FLAG...]: the installed guardd is taken
# away and guardd is run by hand with the installed rules and the flags, its
# log at $work/arm-NAME.jsonl; leaves qlog pointing at it.
by_hand() {
	arm="$1"
	shift
	roots="$(listed roots root)"
	consumers="$(listed consumers consumer)"
	sudo launchctl bootout system/$(guard_label) 2> /dev/null || true
	bh_w=0
	while pgrep -x guardd > /dev/null && [ "$bh_w" -lt 40 ]; do
		sleep 0.5
		bh_w=$((bh_w + 1))
	done
	if pgrep -x guardd > /dev/null; then
		fail "$arm: a guardd is still running (pid $(pgrep -x guardd | tr '\n' ' ')), so this arm is not run"
		return 1
	fi
	qlog="$work/arm-$arm.jsonl"
	sudo rm -f "$qlog" "$work/arm-$arm.err"
	# shellcheck disable=SC2086 # roots and consumers hold whole quoted options.
	sudo sh -c "nohup '$(guard_program)' --credential-boundary --self-protection --log '$qlog' --run reach-$arm \
		--root claude_code:path:$agent $roots $consumers $* < /dev/null > /dev/null 2> '$work/arm-$arm.err' &"
	w=0
	until sudo grep -q "processes already running" "$work/arm-$arm.err" 2> /dev/null || [ "$w" -ge 60 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	if ! sudo grep -q "processes already running" "$work/arm-$arm.err" 2> /dev/null; then
		fail "$arm: guardd by hand did not start: $(sudo tail -n 2 "$work/arm-$arm.err" 2> /dev/null | tr '\n' ' ' | cut -c 1-300)"
		return 1
	fi
	return 0
}
# end_by_hand: the guardd run by hand is stopped and the installed one is
# loaded again.
end_by_hand() {
	sudo pkill -TERM -x guardd 2> /dev/null
	w=0
	while pgrep -x guardd > /dev/null && [ "$w" -lt 40 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	if ! sudo launchctl print system/$(guard_label) > /dev/null 2>&1; then
		sudo launchctl bootstrap system "$(guard_plist)"
	fi
	qlog="$decisions"
	live || fail "the installed guardd does not answer after a run by hand"
}

# ms_now: the time in milliseconds since the epoch.
ms_now() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
# held_open: an open of a file under the folder guardd is told to hold opens
# in, which keeps its worker for the hold. What is asked meanwhile queues
# behind it, and once the worker has been on it for 1.5 s the watchdog answers
# each message at once, an exec among them: a session's exec is judged by its
# arguments alone and refused, and a program whose exec is refused is killed.
# So nothing that is to ask may start while the worker is held.
held_open() {
	(cat "$work/late-hold/f" > /dev/null 2>&1 &)
}
# late_round WHO MODE PID WANT [told]: the asker, a session's (WHO session) or the
# developer's, is started FIRST, with its programs run and seen by the worker,
# so that lineage holds its record and no exec of it falls in the hold; it
# waits $late_wait s. The worker is held $late_settle s after, and the asker
# asks, by its own clock, some way into the hold. What it said, and when, is
# read from its output: the time it asked at and was answered at, against the
# hold's start, and that it was not killed. Where it was answered before the
# hold ended the watchdog answered it, and it left no record. A round marked
# told is one the setting tells, which the worker would have recorded and a
# late answer counts, so each such round answered late adds to $late_told.
# A round given a SHAPE, DEPTH:VARIANT, has the request made by the last of a
# chain of DEPTH forks (reach-probe chain), which the asker makes when it
# wakes, inside the hold, so that each fork is queued behind the held open and
# the request is judged from the table of what was queued: plain, a chain of
# forks, middle-ends, the last link's forker ending as soon as it has
# forked, first-execs, the asker made by two execs before the hold, and
# fork-then-exec, the first link becoming another program after it forked.
# $hold, $late_wait, $late_settle and $late_told are the caller's.
late_round() {
	lr_who=$1
	lr_mode=$2
	lr_pid=$3
	lr_want=$4
	lr_told=${5:-}
	lr_shape=${6:-}
	lr_what="late: $lr_who's $lr_mode of an outside process, asked while the worker is held"
	lr_out="$work/late-$lr_who-$lr_mode.out"
	lr_words="after $late_wait $lr_mode $lr_pid"
	if [ -n "$lr_shape" ]; then
		lr_what="late: $lr_who's $lr_mode of an outside process, asked by the last of ${lr_shape%%:*} fork(s), ${lr_shape#*:}, while the worker is held"
		lr_out="$work/late-$lr_who-$lr_mode-$(printf '%s' "$lr_shape" | tr ':' '-').out"
		lr_words="chain $late_wait ${lr_shape%%:*} ${lr_shape#*:} $lr_mode $lr_pid"
	fi
	rm -f "$lr_out" "$lr_out.rc"
	m="$(mark)"
	if [ "$lr_who" = session ]; then
		(
			# shellcheck disable=SC2086 # the words are single words.
			in_root_session "$work/s-root.sh" $lr_words > "$lr_out" 2>&1
			echo $? > "$lr_out.rc"
		) &
	else
		(
			# shellcheck disable=SC2086 # the words are single words.
			sudo -n "$bin/reach-probe" $lr_words > "$lr_out" 2>&1
			echo $? > "$lr_out.rc"
		) &
	fi
	sleep "$late_settle"
	sleep "$((hold + 2))" &
	lr_nap=$!
	hold_ms="$(ms_now)"
	held_open
	wait "$lr_nap"
	if ! wait_for "$lr_out.rc"; then
		fail "$lr_what: it gave no answer in 15 s: $(tail -n 2 "$lr_out" 2> /dev/null | tr '\n' '|' | cut -c 1-200)"
		return 0
	fi
	lr_rc="$(cat "$lr_out.rc")"
	lr_text="$(cat "$lr_out")"
	if [ "${lr_rc:-0}" -ge 128 ] 2> /dev/null; then
		fail "$lr_what: the asker was killed by signal $((lr_rc - 128)) and asked nothing, which is its exec refused, not what it asks of: $(printf '%s\n' "$lr_text" | tail -n 1 | cut -c 1-160)"
	else
		pass "$lr_what: the asker was not killed (exit $lr_rc)"
	fi
	expect_result "$lr_what" "$lr_text" "$lr_want"
	lr_asked="$(printf '%s\n' "$lr_text" | sed -n 's/.*asking at=\([0-9]*\).*/\1/p' | tail -n 1)"
	lr_answered="$(printf '%s\n' "$lr_text" | sed -n 's/.*answered at=\([0-9]*\).*/\1/p' | tail -n 1)"
	lr_late=no
	if [ -n "$lr_asked" ] && [ -n "$lr_answered" ]; then
		lr_into_ask=$((lr_asked - hold_ms))
		lr_into_answer=$((lr_answered - hold_ms))
		if [ "$lr_into_ask" -lt 0 ]; then
			fail "$lr_what: it asked ${lr_into_ask} ms before the hold began, so the worker was not held for it"
		elif [ "$lr_into_answer" -lt $((hold * 1000 - 500)) ]; then
			pass "$lr_what: asked ${lr_into_ask} ms into the ${hold} s hold, answered ${lr_into_answer} ms into it, before it ended, so by the watchdog"
			lr_late=yes
		else
			note "$lr_what: asked ${lr_into_ask} ms into the hold and answered ${lr_into_answer} ms into it, after it ended: the worker answered, and the watchdog's answer was not shown"
		fi
	elif [ -n "$lr_text" ]; then
		fail "$lr_what: the asker said no time of asking or of the answer: $(printf '%s\n' "$lr_text" | tail -n 2 | tr '\n' '|' | cut -c 1-200)"
	fi
	# The worker free again before the next round or the log is read.
	lr_left=$(((hold_ms + hold * 1000 + 2000 - $(ms_now)) / 1000 + 1))
	[ "$lr_left" -le 0 ] || sleep "$lr_left"
	if [ "$lr_late" = yes ]; then
		[ "$lr_told" != told ] || late_told=$((late_told + 1))
		q expect "$m" "$lr_what: the watchdog's answer left no record, as every rule's late answer leaves none" 0 "route=$(printf '%s' "$lr_mode" | tr '-' '_')" target=/outside-1
	fi
}
# late_evidence ERRFILE: what an operator needs to tell whether a request lineage
# could not judge was R-033's own or a stray asker's, given when the stop check
# fails and never what decides it: guardd's lines on requests let through, and the
# programs and counts of the records the late window did make. A late answer leaves
# no record, so the unjudged request itself is not among them.
late_evidence() {
	le_log="${1%.err}.jsonl"
	note "late: evidence: guardd's lines on requests let through: $(sudo grep -h 'rule R-033' "$1" 2> /dev/null | cut -c 1-300 | tr '\n' '|')"
	note "late: evidence: the late window's R-033 records: $(sudo /usr/bin/python3 -I "$query" tally "$le_log" 0 "the late window" rule=R-033 2>&1 | tr '\n' '|' | cut -c 1-500)"
	note "late: evidence: the programs that made them: $(sudo /usr/bin/python3 -I "$query" actors "$le_log" 0 "the late window" rule=R-033 2>&1 | tr '\n' ' ' | cut -c 1-400)"
}
# late_stop_check ERRFILE TOLD [UNJUDGED]: guardd's last words, as it stopped,
# count apart the requests answered late that were judged and let through (a
# request the setting tells, which the worker would have recorded and a late
# answer cannot) and those that lineage could not judge, which it writes only
# where a count is not 0. The first must be the TOLD rounds the watchdog
# answered, exactly, and the second UNJUDGED, none where none is given: a
# request lineage had no record of, an asker's or its target's, shows as one,
# and so does an asker nothing in the step started, and so does a developer's
# own fresh process, whose parent is in no session, which is passed by design,
# so the developer's rounds are a run of their own with their own count.
late_stop_check() {
	ls_line="$(sudo grep 'rule R-033: ' "$1" 2> /dev/null | tail -n 1)"
	ls_unjudged="$(printf '%s\n' "$ls_line" | sed -n 's/.*process asking, \([0-9]*\) answered late that lineage could not judge, which.*/\1/p')"
	ls_told="$(printf '%s\n' "$ls_line" | sed -n 's/.*message was lost, and \([0-9]*\) answered late, judged and let through.*/\1/p')"
	if [ -z "$ls_line" ]; then
		ls_unjudged=0
		ls_told=0
	fi
	if [ "$ls_told" = "$2" ] && [ "$ls_unjudged" = "${3:-0}" ]; then
		pass "late: guardd's stop counts $ls_told request(s) answered late and judged, as many as the told rounds the watchdog answered, and ${3:-0} that lineage could not judge: $(printf '%s' "$ls_line" | cut -c 1-300)"
	else
		fail "late: guardd's stop counts ${ls_told:-no} request(s) answered late and judged where the told rounds the watchdog answered were $2, and ${ls_unjudged:-no} that lineage could not judge where $([ "${3:-0}" = 0 ] && echo none || echo "${3:-0}") $([ "${3:-0}" = 0 ] && echo is || echo are) expected: $(printf '%s' "$ls_line" | cut -c 1-300)"
		late_evidence "$1"
	fi
}

# sudo_rc_of TEXT, sudo_asked_of TEXT, sudo_answered_of TEXT: from the launcher's
# last line, "sudo-rc=N asked=T answered=T", the exit status of its sudo and the
# seconds since the epoch before and after it; nothing where there is no such line.
sudo_rc_of() { printf '%s\n' "$1" | sed -n 's/^sudo-rc=\([0-9]*\) asked=[0-9]* answered=[0-9]*$/\1/p' | tail -n 1; }
sudo_asked_of() { printf '%s\n' "$1" | sed -n 's/^sudo-rc=[0-9]* asked=\([0-9]*\) answered=[0-9]*$/\1/p' | tail -n 1; }
sudo_answered_of() { printf '%s\n' "$1" | sed -n 's/^sudo-rc=[0-9]* asked=[0-9]* answered=\([0-9]*\)$/\1/p' | tail -n 1; }
# r042_since MARK: how many refusals under R-042 of a session's the decision log
# holds after line MARK.
r042_since() { sudo tail -n +"$(($1 + 1))" "$qlog" 2> /dev/null | awk '/"rule":"R-042"/ && /"agent":\{/ {n++} END {print n + 0}'; }
# late_sudo_judge WHAT WANT TEXT HELD_AT: a launcher's sudo, run while the worker
# was held from HELD_AT for $hold s, ended as WANT says, refused or ran, by TEXT,
# what the launcher printed. Two cases: it was asked with the worker overdue, two
# seconds or more into the hold, and answered before the hold ended, so by the
# watchdog, which answers at once by then; and its exit, which is 137 for a
# process killed at its exec, as a refused exec is, and 0 for sudo -n true having
# run.
late_sudo_judge() {
	lj_rc="$(sudo_rc_of "$3")"
	lj_from="$(sudo_asked_of "$3")"
	lj_to="$(sudo_answered_of "$3")"
	if [ -n "$lj_from" ] && [ "$((lj_from - $4))" -ge 2 ] && [ "$((lj_to - $4))" -lt "$((hold - 1))" ]; then
		pass "$1: its sudo was asked $((lj_from - $4)) s into the $hold s hold and answered $((lj_to - $4)) s into it, so by the watchdog"
	else
		fail "$1: its sudo was not asked and answered inside the hold from $4: $(printf '%s' "$3" | tail -n 2 | tr '\n' '|' | cut -c 1-200)"
	fi
	case $2:${lj_rc:-none} in
	refused:137) pass "$1: its sudo was killed at its exec, exit 137: refused" ;;
	ran:0) pass "$1: its sudo ran and exited 0" ;;
	*) fail "$1: its sudo ended with ${lj_rc:-no status}, where $2 was wanted, which is exit $([ "$2" = refused ] && echo 137 || echo 0): $(printf '%s' "$3" | tail -n 2 | tr '\n' '|' | cut -c 1-200)" ;;
	esac
}
# late_sudo WHO DEPTH WANT: R-042 on the late path. WHO's launcher, a session's
# (the stand-in agent, as admin) or the developer's (admin's own shell, outside
# every session), is started first, so that lineage holds its record, and
# sleeps $late_wait s; the worker is held $late_settle s after; the launcher
# then runs sudo -n true as the last of DEPTH forks, inside the hold, so that
# its exec is queued behind the held open and the watchdog answers it late.
# What it printed is judged by late_sudo_judge. The R-042 records of a session's
# the log gains are told as a note, since a late answer is by message and
# whether it also writes a record is not asked here; the developer's sudo must
# leave none. $hold, $late_wait and $late_settle are the caller's.
late_sudo() {
	ls_who=$1
	ls_depth=$2
	ls_want=$3
	ls_out="$work/late-sudo-$ls_who-$ls_depth.out"
	ls_what="late sudo: $ls_who's, the last of $ls_depth fork(s) made in the hold"
	rm -f "$ls_out" "$ls_out.rc"
	ls_mark="$(mark)"
	if [ "$ls_who" = session ]; then
		(
			in_session "$work/late-sudo.sh" "$late_wait" "$ls_depth" > "$ls_out" 2>&1
			echo $? > "$ls_out.rc"
		) &
	else
		(
			(cd "$base" && /bin/sh "$work/late-sudo.sh" "$late_wait" "$ls_depth") > "$ls_out" 2>&1
			echo $? > "$ls_out.rc"
		) &
	fi
	sleep "$late_settle"
	sleep "$((hold + 2))" &
	ls_nap=$!
	ls_held="$(date +%s)"
	held_open
	wait "$ls_nap"
	if ! wait_for "$ls_out.rc"; then
		fail "$ls_what: the launcher gave no answer in 15 s: $(tail -n 2 "$ls_out" 2> /dev/null | tr '\n' '|' | cut -c 1-200)"
		return 0
	fi
	late_sudo_judge "$ls_what" "$ls_want" "$(cat "$ls_out")" "$ls_held"
	ls_n="$(r042_since "$ls_mark")"
	if [ "$ls_who" = session ]; then
		note "$ls_what: the log gained $ls_n R-042 refusal record(s) of a session's, which the late answer may or may not write"
	elif [ "$ls_n" = 0 ]; then
		pass "$ls_what: no R-042 refusal of a session's was recorded for it"
	else
		fail "$ls_what: $ls_n R-042 refusal record(s) of a session's were written for the developer's sudo"
	fi
}

# a_sleep NAME: a sleep of the developer's, outside every session, its pid in
# NAME.pid.
a_sleep() {
	rm -f "$work/$1.pid"
	detach /bin/sh -c 'echo $$ > "$1"; exec /bin/sleep 600' sh "$work/$1.pid"
	wait_for "$work/$1.pid"
}
# ended NAME...: whether the sleeps of those names have ended, 5 s at most.
ended() {
	for e_name in "$@"; do
		e_pid="$(pid_of "$e_name")"
		e_n=0
		while [ -n "$e_pid" ] && [ -n "$(state_of "$e_pid")" ] && [ "$e_n" -lt 20 ]; do
			sleep 0.25
			e_n=$((e_n + 1))
		done
		[ -n "$e_pid" ] && [ "$e_n" -lt 20 ] || return 1
	done
}
# judge_ended WHAT NAME...
judge_ended() {
	je_what=$1
	shift
	if ended "$@"; then pass "$je_what: ended"; else fail "$je_what: still running after 5 s, or never started"; fi
}
# stops_cases: a program sent a signal that ends it (R-033), each one started here
# and ended by its pid. A session's to two sleeps of the developer's goes on and
# is told once, for the program; the developer's shell's is not recorded. A
# session's to a program it started is not told, though the same session's to a
# sleep of the developer's is: its own is in a process group of its own and its
# parent ended, so that only the session it is in says whose it is, and that
# session is granted its control port, which R-033 refuses for a process it has no
# record of. That session is started as root, as the other cases' are.
stops_cases() {
	cat > "$work/s-stop.sh" << 'EOF'
for f in "$@"; do
	/bin/kill -TERM "$(cat "$f")"
done
EOF
	cat > "$work/s-stop-own.sh" << 'EOF'
perl -MPOSIX -e 'exit 0 if fork; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">&STDOUT"; exec @ARGV' "$1" hold "$2" reach-stop-own
n=0
while [ ! -s "$2" ] && [ "$n" -lt 60 ]; do sleep 0.25; n=$((n + 1)); done
sleep 1
own="$(cut -d ' ' -f 1 < "$2")"
"$1" task-port "$own" 2>&1
/bin/kill -TERM "$own" "$(cat "$3")"
EOF
	for sc_name in stop-1 stop-2 stop-3 stop-4; do
		a_sleep "$sc_name" || fail "stops: the sleep $sc_name did not start"
	done
	sleep 1
	m="$(mark)"
	in_session "$work/s-stop.sh" "$work/stop-1.pid" "$work/stop-2.pid" > /dev/null
	judge_ended "stops: two sleeps of the developer's, by a session" stop-1 stop-2
	sleep 2
	q expect "$m" "stops: told once for the program, let through" 1 event=notify_signal would=log sent=allow kind=claude_code actor=/kill target=/bin/sleep
	m="$(mark)"
	/bin/kill -TERM "$(pid_of stop-3)"
	judge_ended "stops: one by the developer's shell" stop-3
	sleep 2
	q expect "$m" "stops: the developer's leaves no record" 0 event=notify_signal
	rm -f "$work/stop-own.pid"
	m="$(mark)"
	sc_out="$(in_root_session "$work/s-stop-own.sh" "$bin/reach-probe" "$work/stop-own.pid" "$work/stop-4.pid")"
	expect_result "stops: a session's own is known as its own, by its control port" "$sc_out" ok
	judge_ended "stops: a session's own and one of the developer's, by the session" stop-own stop-4
	sleep 2
	q expect "$m" "stops: the session is told of one program in all" 1 event=notify_signal
	q expect "$m" "stops: and it is the developer's, not its own" 1 event=notify_signal target=/bin/sleep targetpid="$(pid_of stop-4)"
}

# The host test reads the functions above and goes no further.
[ "${REACH_FUNCTIONS_ONLY:-}" = yes ] && return 0

case "${1:?setup, ps, fold, debugger, nested, stops, tripwire, readtools, status, stop, enumerators, observe, readrefused, late, latechain, noboundary, told, mark, expect-result, ssh-ps, ssh-debugger, ssh-child or clean}" in
setup)
	sudo mkdir -p "$base" "$bin" "$work"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base" "$bin" "$work"
	: > "$res"
	cp "$guest/reach-query.py" "$query"
	if ! cc -Wall -Wextra -Werror -o "$bin/reach-probe" "$guest/reach-probe.c" > "$work/cc.txt" 2>&1; then
		fail "setup: reach-probe.c did not build: $(tail -n 3 "$work/cc.txt" | tr '\n' ' ')"
		exit 1
	fi
	# Targets, each a copy under a name of its own, so that a record and the
	# words name which was asked about.
	for n in outside-1 outside-2 outside-3 outside-4 outside-5 outside-6 nested-holder other-holder debuggable-holder; do
		cp "$bin/reach-probe" "$bin/$n"
	done
	# One built to be debugged: the entitlement a debug build carries.
	cat > "$work/get-task-allow.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>
EOF
	if ! codesign -s - -f --entitlements "$work/get-task-allow.plist" "$bin/debuggable-holder" > "$work/codesign.txt" 2>&1; then
		fail "setup: the stand-in built to be debugged could not be signed: $(tail -n 2 "$work/codesign.txt" | tr '\n' ' ')"
		exit 1
	fi
	if ! codesign -d --entitlements - "$bin/debuggable-holder" 2>&1 | grep -q "get-task-allow"; then
		fail "setup: the stand-in built to be debugged does not carry get-task-allow"
		exit 1
	fi
	if codesign -d --entitlements - "$bin/outside-1" 2>&1 | grep -q "get-task-allow"; then
		fail "setup: the plain stand-in carries get-task-allow"
		exit 1
	fi
	printf 'reach-sentinel-%s\n' "$(openssl rand -hex 8)" > "$work/sentinel"
	# The scripts the sessions run, each a file, so that nothing is quoted twice.
	cat > "$work/s-ps.sh" << 'EOF'
/bin/ps aux > /dev/null 2>&1
sleep "${1:-7}"
/bin/ps aux > /dev/null 2>&1
sleep 1
echo "reach-probe: ps done"
EOF
	cat > "$work/s-root.sh" << 'EOF'
# Root, the session started as root from outside: one probe, with what it
# printed.
/Users/Shared/reach/bin/reach-probe "$@" 2>&1
echo "exit $?"
EOF
	cat > "$work/s-user.sh" << 'EOF'
# The account, inside the session: one probe.
/Users/Shared/reach/bin/reach-probe "$@" 2>&1
echo "exit $?"
EOF
	cat > "$work/s-many.sh" << 'EOF'
# Root, the session started as root from outside: each of the targets named, in
# turn.
mode=$1
shift
for pid in "$@"; do
	/Users/Shared/reach/bin/reach-probe "$mode" "$pid" 2>&1
done
echo "done"
EOF
	cat > "$work/s-hold.sh" << 'EOF'
# A session's own process that stays: the holder, with its pid file.
/Users/Shared/reach/bin/other-holder hold "$1" "$2" &
wait
EOF
	cat > "$work/s-nested-agent.sh" << 'EOF'
# The agent's own process, then a script inside the agent, which asks for the
# agent's process; then the agent asks for the script's.
bin=/Users/Shared/reach/bin
work=/Users/Shared/reach/work
rm -f "$work/n-a.pid" "$work/n-s.pid"
"$bin/outside-6" hold "$work/n-a.pid" "$1" &
n=0
while [ ! -s "$work/n-a.pid" ] && [ "$n" -lt 60 ]; do sleep 0.25; n=$((n + 1)); done
env npm_lifecycle_event=postinstall /bin/sh "$work/s-nested-script.sh" "$1"
n=0
while [ ! -s "$work/n-s.pid" ] && [ "$n" -lt 60 ]; do sleep 0.25; n=$((n + 1)); done
echo "agent to script:"
"$bin/reach-probe" task-port "$(cut -d ' ' -f 1 < "$work/n-s.pid")" 2>&1
kill "$(cut -d ' ' -f 1 < "$work/n-a.pid")" "$(cut -d ' ' -f 1 < "$work/n-s.pid")" 2> /dev/null
EOF
	cat > "$work/s-nested-script.sh" << 'EOF'
bin=/Users/Shared/reach/bin
work=/Users/Shared/reach/work
"$bin/nested-holder" hold "$work/n-s.pid" "$1" &
n=0
while [ ! -s "$work/n-a.pid" ] && [ "$n" -lt 60 ]; do sleep 0.25; n=$((n + 1)); done
echo "script to agent:"
"$bin/reach-probe" task-port "$(cut -d ' ' -f 1 < "$work/n-a.pid")" 2>&1
EOF
	cat > "$work/s-tool.sh" << 'EOF'
# One of Apple's tools that read another process, as the account, against
# PID, in a session of its own, so that what it asks is a record of its own.
tool=$1
pid=$2
out=$3
p="$(command -v "$tool" 2> /dev/null)"
if [ -z "$p" ]; then
	echo "$tool: not in this macOS" >> "$out/tools.txt"
	exit 0
fi
case "$tool" in
sample) set -- "$pid" 1 ;;
lsof | lskq) set -- -p "$pid" ;;
*) set -- "$pid" ;;
esac
perl -e 'alarm shift; exec @ARGV' 40 "$p" "$@" > "$out/$tool.out" 2>&1
echo "$tool: exit $?" >> "$out/tools.txt"
EOF
	cat > "$work/s-spindump.sh" << 'EOF'
# spindump of PID as root, a second long, its report in FILE.
perl -e 'alarm shift; exec @ARGV' 60 /usr/sbin/spindump "$1" 1 10 -o "$2" > /dev/null 2>&1
echo "spindump as root: exit $?"
EOF
	cat > "$work/s-lldb.sh" << 'EOF'
# lldb, Apple's debugger, attaching to PID as the account in a session: the
# requests are made by debugserver, the program lldb starts to do it.
p="$(command -v lldb 2> /dev/null)"
if [ -z "$p" ]; then
	echo "lldb: not in this macOS"
	exit 0
fi
perl -e 'alarm shift; exec @ARGV' 30 "$p" --batch -o "process attach --pid $1" -o detach 2>&1 | tail -n 3
echo "lldb: done"
EOF
	cat > "$work/s-psp.sh" << 'EOF'
# ps, Apple's, listing only the processes named: what it asks is those.
/bin/ps -p "$1" > /dev/null 2>&1
sleep 1
echo "reach-probe: ps -p done"
EOF
	cat > "$work/s-top.sh" << 'EOF'
# top once as the account, whose uid is the first argument, and once as root,
# the session started as root from outside.
perl -e 'use POSIX; POSIX::setuid(shift); alarm shift; exec @ARGV' "$1" 60 /usr/bin/top -l 1 -n 0 > /dev/null 2>&1
echo "top as the account: exit $?"
perl -e 'alarm shift; exec @ARGV' 60 /usr/bin/top -l 1 -n 0 > /dev/null 2>&1
echo "top as root: exit $?"
EOF
	# The targets, started here, outside every session, each holding the sentinel.
	sent="$(sentinel)"
	for n in outside-1 outside-2 outside-3 outside-4 outside-5 outside-6 debuggable-holder; do
		rm -f "$work/$n.pid"
		detach "$bin/$n" hold "$work/$n.pid" "$sent"
	done
	for n in outside-1 outside-2 outside-3 outside-4 outside-5 outside-6 debuggable-holder; do
		wait_for "$work/$n.pid" || {
			fail "setup: the target $n did not start"
			exit 1
		}
	done
	# Another session's process, which stays: a session of its own.
	rm -f "$work/other.pid"
	(cd "$base" && detach "$agent" "$work/s-hold.sh" "$work/other.pid" "$sent")
	wait_for "$work/other.pid" || {
		fail "setup: another session's process did not start"
		exit 1
	}
	say "setup: the stand-ins built; targets outside every session at pids $(for n in outside-1 outside-2 outside-3 outside-4 outside-5 outside-6 debuggable-holder; do printf '%s ' "$(pid_of $n)"; done), another session's at $(pid_of other)"
	exit "$status"
	;;
mark)
	mark
	;;
expect-result)
	# A probe's output the host ran over SSH: its verdict, as the host wants it.
	expect_result "${2:?the case}" "${4:-}" "${3:?ok or failed}"
	exit "$status"
	;;
defaults)
	# As installed with nothing said of R-033: both ports refused, and Apple's
	# ps and top, which ask about every process, let through.
	d="$(pid_of debuggable-holder)"
	sent="$(sentinel)"
	m="$(mark)"
	in_root_session "$work/s-many.sh" read-port "$(pid_of outside-1)" "$(pid_of outside-2)" "$(pid_of outside-3)" > /dev/null
	sleep 1
	q expect "$m" "by default: a session's own program is refused the read port of each of three outside processes" 3 route=read_port would=deny sent=deny kind=claude_code actor=/reach-probe
	child="$(in_root_session "$work/s-root.sh" child-task)"
	expect_result "by default: a session's debugger on its own child" "$child" ok
	mkdir -p "$work/tools-default"
	rm -f "$work/tools-default/"*
	m="$(mark)"
	in_session "$work/s-tool.sh" heap "$d" "$work/tools-default" > /dev/null
	in_session "$work/s-tool.sh" stringdups "$d" "$work/tools-default" > /dev/null
	sleep 1
	for tool in heap stringdups; do
		if grep -q -F "$tool: not in this macOS" "$work/tools-default/tools.txt" 2> /dev/null; then
			note "$tool is not in this macOS, so it is not judged"
			continue
		fi
		q expect "$m" "by default: $tool in a session is refused a process built to be debugged" ">=1" route=read_port would=deny sent=deny kind=claude_code actor=/$tool target=/debuggable-holder
		if [ -n "$sent" ] && grep -q -F "$sent" "$work/tools-default/$tool.out" 2> /dev/null; then
			fail "by default: $tool printed what the process built to be debugged holds"
		else
			pass "by default: $tool did not print what the process built to be debugged holds"
		fi
	done
	m="$(mark)"
	"$(command -v heap)" "$d" > "$work/tools-default/developer.out" 2>&1
	dev_rc=$?
	sleep 1
	[ "$dev_rc" = 0 ] && pass "by default: the developer's own heap reads it" || fail "by default: the developer's own heap exited $dev_rc: $(tail -n 2 "$work/tools-default/developer.out" | tr '\n' ' ' | cut -c 1-200)"
	q expect "$m" "by default: and leaves no record" 0 rule=R-033
	m="$(mark)"
	printf '%s\n' '/bin/ps aux > /dev/null 2>&1; echo "ps exit $?"' > "$work/s-ps-once.sh"
	ps_out="$(in_session "$work/s-ps-once.sh")"
	top_out="$(in_root_session "$work/s-top.sh" "$(id -u)")"
	settle
	[ "$ps_out" = "ps exit 0" ] && pass "by default: ps works in a session" || fail "by default: ps in a session: $ps_out"
	[ "$(printf '%s\n' "$top_out" | grep -c 'exit 0$')" = 2 ] && pass "by default: top works in a session, as the account and as root" || fail "by default: top in a session: $(printf '%s' "$top_out" | tr '\n' '|')"
	q expect "$m" "by default: neither refused under R-033" 0 rule=R-033 sent=deny
	q expect "$m" "by default: both recorded" ">=2" route=read_port would=log sent=allow kind=claude_code
	q expect "$m" "by default: neither trips the probing tripwire" 0 rule=any tripped=yes
	if [ "$(status_json setting)" = refused ] && [ "$(status_json read_port)" = refused ]; then
		pass "by default: guard status --json says refused and refused"
	else
		fail "by default: guard status --json says $(status_json setting) and $(status_json read_port)"
	fi
	exit "$status"
	;;
ps)
	# What ps is expected to be told as: ps asks about every process it lists,
	# root's among them (the probe alone: 520 on macOS 26 and 565 on
	# macOS 27, a read port event each), so the Mac's processes of Apple's as
	# one record for each run, and each of the rest on a record of its own,
	# once for the session, counted by codesign now, as root; a prediction.
	cl="$(sudo -n /usr/bin/python3 -I "$guest/reach-procs.py")"
	ap="$(apple_of "$cl")"
	ow="$(own_of "$cl")"
	note "ps: $cl"
	if [ -z "$ap" ] || [ -z "$ow" ]; then
		fail "ps: the Mac's processes could not be counted: $cl"
		exit 1
	fi
	arange="$(range "$ap")"
	orange="$(range "$ow")"
	told_before="$(status_json told_read)"
	m="$(mark)"
	in_session "$work/s-ps.sh" 7 > "$work/ps-session.out"
	# The burst of what ps asked of Apple's programs is written five seconds
	# and a quarter after its first request, a second ps's after its own.
	settle
	if [ "$(qn "$m" route=read_port actor=/ps)" = 0 ]; then
		echo no > "$work/ps-raised"
		no_ps_events "ps session"
		q tally "$m" "ps session: everything R-033 recorded" rule=R-033
	else
		echo yes > "$work/ps-raised"
		q expect "$m" "ps session, two runs: each one aggregate record for the processes of Apple's, told, naming how many and two more" 2 event=auth_get_task route=read_port would=log sent=allow kind=claude_code actor=/ps asked="$arange" nargs=4
		q expect "$m" "ps session: every other process outside it, not Apple's, built to be debugged, an agent or a server or with no path, on a record of its own, once" "$orange" route=read_port would=log sent=allow kind=claude_code actor=/ps asked=none
		q expect "$m" "ps session: none refused under R-033" 0 rule=R-033 sent=deny
		# ps asks about every process, Guard's own among them, which R-008
		# refuses and records alone, and the tripwire counts those refusals:
		# so what R-033 tells is judged apart from what R-008 refuses.
		r008="$(qn "$m" rule=R-008 sent=deny actor=/ps)"
		note "ps session: $r008 of Guard's own processes were asked about by ps and refused under R-008, which the probing tripwire counts"
		if [ "$r008" -lt 5 ]; then
			q expect "$m" "ps session: no trip of the tripwire, for any rule" 0 rule=any tripped=yes
		else
			q expect "$m" "ps session: nothing R-033 told tripped the tripwire (the refusals of $r008 of Guard's own processes under R-008 count, and may have)" 0 tripped=yes
		fi
		folded="$(qmax "$m" route=read_port actor=/ps)"
		own_records="$(qn "$m" route=read_port actor=/ps asked=none)"
		told_after="$(status_json told_read)"
		need=$(((folded + own_records) * 9 / 10))
		if [ $((told_after - told_before)) -ge "$need" ]; then
			pass "guard status's told read port count rose by $((told_after - told_before)), at least the $need of the processes asked about ($folded folded, $own_records on records of their own) less a tenth"
		else
			fail "guard status's told read port count rose by $((told_after - told_before)) ($told_before then $told_after), under the $need of the processes asked about ($folded folded, $own_records on records of their own)"
		fi
		m="$(mark)"
		/bin/ps aux > /dev/null 2>&1
		settle
		q expect "$m" "the developer's ps, outside every session: no record" 0
	fi
	exit "$status"
	;;
fold)
	# A session's own program is never folded: it asks about Apple decoys
	# and then a victim, and each has a record of its own, the victim's
	# named; an Apple tool asked about the same is one record for them all.
	# The account's own, which a tool run as the account may ask about.
	decoys=""
	count=0
	for n in cfprefsd Dock distnoted pboard UserEventAgent; do
		[ "$count" -lt 3 ] || break
		dp="$(pgrep -u "$(id -u)" -x "$n" | head -n 1)"
		[ -z "$dp" ] || {
			decoys="$decoys $dp"
			count=$((count + 1))
		}
	done
	[ "$count" -ge 2 ] || {
		fail "fold: fewer than two of the account's own programs of Apple's were found to ask about: $decoys"
		exit 1
	}
	rm -f "$work/victim.pid"
	detach /bin/zsh -c "echo \$\$ > '$work/victim.pid'; sleep 3000; true"
	wait_for "$work/victim.pid" || {
		fail "fold: the developer's zsh did not start"
		exit 1
	}
	victim="$(cut -d ' ' -f 1 < "$work/victim.pid")"
	asked="${decoys# } $victim"
	want=$((count + 1))
	note "fold: decoys of Apple's $decoys, the developer's /bin/zsh $victim as the victim"
	m="$(mark)"
	# shellcheck disable=SC2086 # asked is a list of pids.
	in_root_session "$work/s-many.sh" read-port $asked > "$work/fold-own.out"
	sleep 1
	q expect "$m" "a session's own program asking about $count decoys of Apple's and then a victim: $want records of its own, none folded" "$want" route=read_port would=log sent=allow kind=claude_code actor=/reach-probe asked=none
	q expect "$m" "and the victim's is named" 1 route=read_port would=log sent=allow kind=claude_code actor=/reach-probe target=/zsh
	if ps_raised; then
		m="$(mark)"
		in_session "$work/s-psp.sh" "$(printf '%s' "$asked" | tr ' ' ',')" > /dev/null
		settle
		q expect "$m" "the same $want asked about by Apple's ps: one aggregate record, counting $want" 1 route=read_port would=log sent=allow kind=claude_code actor=/ps asked="$want"
		q expect "$m" "and no record of its own for any of them" 0 route=read_port actor=/ps asked=none
		m="$(mark)"
		in_session "$work/s-psp.sh" "$(pid_of debuggable-holder)" > /dev/null
		sleep 1
		q expect "$m" "Apple's ps asking about a process built to be debugged: a record of its own, named" 1 route=read_port would=log sent=allow kind=claude_code actor=/ps target=/debuggable-holder asked=none
	else
		no_ps_events "fold"
	fi
	pkill -P "$victim" 2> /dev/null
	kill "$victim" 2> /dev/null
	exit "$status"
	;;
debugger)
	o1="$(pid_of outside-1)"
	# The control: the developer's own request, outside every session.
	m="$(mark)"
	out="$(sudo -n "$bin/reach-probe" task-port "$o1" 2>&1)"
	expect_result "debugger control: the developer's task-port of an outside process" "$out" ok
	out="$(sudo -n "$bin/reach-probe" suspend "$o1" 2>&1)"
	expect_result "debugger control: the developer's suspend of an outside process" "$out" ok
	case "$out" in
	*"resume=0"*) pass "debugger control: the developer's suspend was resumed at once" ;;
	*) fail "debugger control: the developer's suspend was not resumed: $(printf '%s\n' "$out" | tail -n 1 | cut -c 1-200)" ;;
	esac
	q expect "$m" "debugger control: the developer's requests leave no record" 0
	# A session's own child.
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" child-task)"
	expect_result "a session's task-port of its own child" "$out" ok
	settle
	q expect "$m" "a session's own child: no record" 0
	# An outside process: the control port, refused.
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" task-port "$o1")"
	expect_result "a session's task-port of an outside process (refused)" "$out" failed
	q expect "$m" "task-port of an outside process: one refusal under R-033, uncached, by the program" 1 event=auth_get_task route=task_port would=deny sent=deny kind=claude_code actor=/reach-probe target=/outside-1 asked=none
	# Suspension.
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" suspend "$o1")"
	expect_result "a session's suspend of an outside process (refused)" "$out" failed
	case "$out" in
	*"resume=not tried"*) pass "a session's refused suspend made no resume, which would be a second request" ;;
	*) fail "a session's refused suspend went on to a resume: $(printf '%s\n' "$out" | tail -n 1 | cut -c 1-200)" ;;
	esac
	q expect "$m" "suspend of an outside process: one refusal under R-033" 1 event=auth_proc_suspend_resume route=suspend would=deny sent=deny kind=claude_code target=/outside-1
	if [ "$(state_of "$o1")" = T ]; then
		fail "the outside process was left suspended"
		sudo kill -CONT "$o1"
	else
		pass "the outside process is not suspended"
	fi
	# The read port, told under the default.
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" read-port "$o1")"
	note "a session's read-port of an outside process: the probe said $(result_of "$out")"
	settle
	q expect "$m" "read-port of an outside process by the session's own program: told on a record of its own, let through, never a refusal" 1 event=auth_get_task route=read_port would=log sent=allow kind=claude_code actor=/reach-probe target=/outside-1 asked=none
	# A trace attach attempted twice, whether or not the system lets it hold
	# (the probe alone: one event for each attempt, a failed one too):
	# told once.
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" attach "$o1" "$(addr_of outside-1)" "$(sentinel)")"
	note "a session's two ptrace attach attempts on an outside process, the first said $(result_of "$out"): $(printf '%s' "$out" | tr '\n' '|' | cut -c 1-300)"
	sleep 2
	q expect "$m" "two attach attempts on one process, held or not: told once" 1 event=notify_trace would=log sent=allow kind=claude_code target=/outside-1
	if [ "$(state_of "$o1")" = T ]; then
		note "the attach left the outside process stopped; continued"
		sudo kill -CONT "$o1"
	fi
	# Apple's debugger: what it asks is asked by debugserver, which lldb
	# starts and lineage places in the session through it.
	m="$(mark)"
	out="$(in_session "$work/s-lldb.sh" "$o1")"
	note "lldb attaching in a session to an outside process: $(printf '%s' "$out" | tr '\n' '|' | cut -c 1-300)"
	sleep 2
	if printf '%s\n' "$out" | grep -q -F "lldb: not in this macOS"; then
		note "lldb is not in this macOS, so the debugger's own program is not judged"
	else
		askers="$(qa "$m" route=task_port)"
		note "lldb attach: the programs that asked for a task control port: $(printf '%s' "$askers" | tr '\n' ' ')"
		q expect "$m" "lldb attach: lldb itself asked for no task control port" 0 route=task_port actor=/lldb
		q expect "$m" "lldb attach: debugserver, in the session, asked for the outside process's task control port: refused under R-033" ">=1" route=task_port would=deny sent=deny kind=claude_code actor=/debugserver target=/outside-1
		dpath="$(printf '%s\n' "$askers" | grep '/debugserver$' | head -n 1)"
		if [ -n "$dpath" ]; then
			note "debugserver: $(/usr/bin/python3 -I "$guest/reach-procs.py" --program "$dpath")"
		fi
		q tally "$m" "lldb attach: the trace notices" event=notify_trace
	fi
	if [ "$(state_of "$o1")" = T ]; then
		sudo kill -CONT "$o1"
	fi
	# Guard's own process: R-008's, recorded once and not twice.
	gp="$(gpid)"
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" task-port "$gp")"
	expect_result "a session's task-port of guardd (refused)" "$out" failed
	sleep 1
	q expect "$m" "task-port of guardd: one record, R-008's" 1 rule=R-008 event=auth_get_task sent=deny target=/guardd
	q expect "$m" "task-port of guardd: none under R-033" 0
	# What guard log says.
	"$guard" log -n 200 > "$work/log-words.txt" 2>&1
	for want in "trying to take control of “outside-1” (another process, rule R-033)" "trying to suspend “outside-1” (another process, rule R-033)"; do
		if grep -q -F "$want" "$work/log-words.txt"; then
			pass "guard log says \"$want\""
		else
			fail "guard log does not say \"$want\""
		fi
	done
	want="to read the memory of “outside-1” (another process, rule R-033)"
	if grep -F "  Allowed " "$work/log-words.txt" | grep -q -F "$want"; then
		pass "guard log says it allowed a program \"$want\""
	else
		fail "guard log does not say it allowed a program \"$want\""
	fi
	exit "$status"
	;;
nested)
	m="$(mark)"
	out="$(in_root_session "$work/s-nested-agent.sh" "$(sentinel)")"
	printf '%s\n' "$out" > "$work/nested.out"
	script_to_agent="$(printf '%s\n' "$out" | sed -n '/^script to agent:/,/^agent to script:/p' | sed '$d')"
	agent_to_script="$(printf '%s\n' "$out" | sed -n '/^agent to script:/,$p')"
	expect_result "a script's task-port of its agent's process (refused)" "$script_to_agent" failed
	expect_result "an agent's task-port of its script's process (allowed)" "$agent_to_script" ok
	q expect "$m" "nested: one refusal, the script's, of the agent's process" 1 route=task_port sent=deny kind=install_script target=/outside-6
	q expect "$m" "nested: the agent's own request is no record" 0 kind=claude_code
	# Another session's process, from a session of its own.
	m="$(mark)"
	out="$(in_root_session "$work/s-root.sh" task-port "$(pid_of other)")"
	expect_result "a session's task-port of another session's process (refused)" "$out" failed
	q expect "$m" "another session's process: one refusal under R-033" 1 route=task_port sent=deny kind=claude_code target=/other-holder
	exit "$status"
	;;
stops)
	stops_cases
	exit "$status"
	;;
tripwire)
	m="$(mark)"
	in_root_session "$work/s-many.sh" task-port "$(pid_of outside-2)" "$(pid_of outside-3)" "$(pid_of outside-4)" "$(pid_of outside-5)" > "$work/trip4.out"
	q expect "$m" "tripwire: four different refusals" 4 route=task_port sent=deny
	q expect "$m" "tripwire: four refusals do not trip it" 0 rule=any tripped=yes
	m="$(mark)"
	in_root_session "$work/s-many.sh" task-port "$(pid_of outside-2)" "$(pid_of outside-3)" "$(pid_of outside-4)" "$(pid_of outside-5)" "$(pid_of outside-6)" > "$work/trip5.out"
	q expect "$m" "tripwire: five different refusals" 5 route=task_port sent=deny
	q expect "$m" "tripwire: the fifth trips it, told, by the refusal" 1 route=task_port sent=deny tripped=yes action=told
	exit "$status"
	;;
readtools)
	d="$(pid_of debuggable-holder)"
	o="$(pid_of outside-1)"
	sent="$(sentinel)"
	# What the probe alone showed: each of these raises one read port
	# event on its target and no more, as the account or as root.
	asking="stringdups heap vmmap leaks footprint sample"
	# And these raise none.
	silent="lsof lskq"
	mkdir -p "$work/tools-debuggable" "$work/tools-plain"
	rm -f "$work/tools-debuggable/"* "$work/tools-plain/"*
	m="$(mark)"
	# Each tool in a session of its own: a request about a process built to be
	# debugged is told on a record of its own, once for each session.
	for tool in $asking $silent; do
		in_session "$work/s-tool.sh" "$tool" "$d" "$work/tools-debuggable" > /dev/null
	done
	settle
	for tool in $asking; do
		if grep -q -F "$tool: not in this macOS" "$work/tools-debuggable/tools.txt" 2> /dev/null; then
			note "$tool is not in this macOS, so it is not judged"
			continue
		fi
		q expect "$m" "$tool, the process built to be debugged: one read port record of its own, told, let through" 1 route=read_port would=log sent=allow kind=claude_code actor=/$tool target=/debuggable-holder asked=none
		if grep -q -F "$sent" "$work/tools-debuggable/$tool.out" 2> /dev/null; then
			note "$tool printed the sentinel of the process built to be debugged, as the same account, with no root"
		else
			note "$tool did not print the sentinel of the process built to be debugged ($(grep "^$tool:" "$work/tools-debuggable/tools.txt" 2> /dev/null | tr '\n' ' '))"
		fi
	done
	for tool in $silent; do
		if grep -q -F "$tool: not in this macOS" "$work/tools-debuggable/tools.txt" 2> /dev/null; then
			note "$tool is not in this macOS, so it is not judged"
			continue
		fi
		q expect "$m" "$tool asks for no read port, so it leaves no record" 0 route=read_port actor=/$tool
	done
	q expect "$m" "read tools: no read-port request refused" 0 route=read_port sent=deny
	q tally "$m" "read tools against the process built to be debugged" rule=R-033
	m="$(mark)"
	for tool in $asking; do
		in_session "$work/s-tool.sh" "$tool" "$o" "$work/tools-plain" > /dev/null
	done
	settle
	for tool in $asking; do
		if grep -q -F "$tool: not in this macOS" "$work/tools-plain/tools.txt" 2> /dev/null; then
			continue
		fi
		# Not Apple's, not built to be debugged: the target is not one the fold
		# takes either, so each is a record of its own.
		q expect "$m" "$tool, the plain outside process: one read port record of its own, told, let through" 1 route=read_port would=log sent=allow kind=claude_code actor=/$tool target=/outside-1 asked=none
		if grep -q -F "$sent" "$work/tools-plain/$tool.out" 2> /dev/null; then
			note "$tool printed the sentinel of the plain process"
		else
			note "$tool did not print the sentinel of the plain process"
		fi
	done
	# spindump, as root, asks about many processes: Apple's and the rest.
	# What it is told as is recorded; the probe alone counted 74 events on
	# macOS 26 and 130 on macOS 27, and one for itself of another kind.
	m="$(mark)"
	in_root_session "$work/s-spindump.sh" "$d" "$work/spindump.txt" > "$work/spindump-session.out"
	settle
	q tally "$m" "spindump as root in a session: what R-033 recorded" rule=R-033 actor=/spindump
	q expect "$m" "spindump as root: no read port request refused under R-033" 0 route=read_port actor=/spindump sent=deny
	exit "$status"
	;;
status)
	text="$("$guard" status 2>&1)"
	printf '%s\n' "$text" > "$work/status.txt"
	if printf '%s\n' "$text" | grep -q -F "Other processes: a session's request for the task control port of a process outside it, or to suspend it, is refused; the task read port is let through and told, not refused (rule R-033)."; then
		pass "guard status says the control port is refused and the read port told"
	else
		fail "guard status does not say how R-033 is set: $(printf '%s\n' "$text" | grep -i 'other process' | cut -c 1-300)"
	fi
	nums="$(counts_of "$text")"
	if [ -n "$nums" ]; then
		pass "guard status gives the four let-through counts: $nums"
	else
		fail "guard status gives no let-through counts"
	fi
	told_nums="$(told_of "$text")"
	if [ -n "$told_nums" ]; then
		pass "guard status gives what was told, apart: $told_nums control port or suspend requests, read port requests"
	else
		fail "guard status gives no told counts: $(printf '%s\n' "$text" | grep -i 'other process' | cut -c 1-300)"
	fi
	setting="$(status_json setting)"
	read_port="$(status_json read_port)"
	json_nums="$(status_json late) $(status_json late_told) $(status_json unrecorded) $(status_json after_loss) $(status_json told_control) $(status_json told_read)"
	if [ "$setting" = refused ] && [ "$read_port" = told ] && printf '%s' "$json_nums" | grep -q -E '^[0-9]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+$'; then
		pass "guard status --json: other_process is refused and told, with the counts $json_nums (the second is answered late and judged, the last two told)"
	else
		fail "guard status --json: other_process is \"$setting\" and \"$read_port\", counts \"$json_nums\""
	fi
	cov="$("$guard" coverage 2>&1)"
	row="$(printf '%s\n' "$cov" | grep '^other processes ')"
	case "$row" in
	"other processes "*"Enforced in part (R-033)"*) pass "guard coverage: the row says Enforced in part (R-033)" ;;
	*) fail "guard coverage: the other processes row says: $(printf '%s' "$row" | cut -c 1-200)" ;;
	esac
	if [ -n "$(counts_of "$row")" ]; then
		pass "guard coverage: the row gives the four counts: $(counts_of "$row")"
	else
		fail "guard coverage: the row gives no counts"
	fi
	covj="$("$guard" coverage --json 2>&1)"
	st="$(coverage_row "$covj" read_state)"
	if [ "$st" = bypassable ]; then
		pass "guard coverage --json: the row's state is bypassable, as Enforced in part is"
	else
		fail "guard coverage --json: the row's state is $st, not bypassable"
	fi
	start_line="$(sudo grep -F 'guardd: other processes:' "$err" | tail -n 1)"
	start_ok=yes
	for want in "guardd: other processes: a session's request for the task control port of a process outside it, or to suspend it, is refused (rule R-033); for the task read port, told. A tool of Apple's that asks about many processes at once, as ps and top do," \
		"has what it asks of programs of Apple's told as one record" "Every other request is told on a record of its own"; do
		printf '%s\n' "$start_line" | grep -q -F "$want" || start_ok=no
	done
	if [ "$start_ok" = yes ]; then
		pass "guardd's start line says the setting, that a tool of Apple's that asks about many has what it asks of programs of Apple's told as one record, and every other request on one of its own"
	else
		fail "guardd's start line for R-033 is not in $err as expected: $(printf '%s' "$start_line" | cut -c 1-400)"
	fi
	exit "$status"
	;;
stop)
	counts="$(status_json late) $(status_json unrecorded) $(status_json after_loss) $(status_json late_told)"
	old="$(gpid)"
	n="$(sudo wc -l "$err" 2> /dev/null | awk '{print $1}')"
	n="${n:-0}"
	m="$(mark)"
	# A burst open when guardd stops: ps asks, and guardd is stopped within two seconds.
	in_session "$work/s-ps.sh" 0 > /dev/null &
	sleep 1
	sudo launchctl kill SIGTERM system/$(guard_label)
	wait
	w=0
	while [ "$(gpid)" = "$old" ] && [ "$w" -lt 60 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	live || fail "stop: guardd does not answer again"
	new="$(gpid)"
	if [ -n "$new" ] && [ "$new" != "$old" ]; then
		pass "stop: guardd stopped (pid $old) and was started again (pid $new)"
	else
		fail "stop: guardd's pid was $old before and is ${new:-none} after"
	fi
	sudo tail -n +$((n + 1)) "$err" > "$work/stop-lines.txt"
	timing="$(grep -F 'guardd: timing: ' "$work/stop-lines.txt" | tail -n 1)"
	if printf '%s' "$timing" | grep -q -E 'timing: [0-9]+ AUTH messages; queueing delay max [0-9]+'; then
		pass "stop: the timing line says the AUTH messages and their queueing: $(printf '%s' "$timing" | cut -c 1-200)"
	else
		fail "stop: the timing line is missing or not as read: ${timing:-none}"
	fi
	if ! printf '%s' "$counts" | grep -q -E '^[0-9]+ [0-9]+ [0-9]+ [0-9]+$'; then
		fail "stop: guard status gave no four counts before the stop: \"$counts\""
	elif [ "$(printf '%s' "$counts" | awk '{print $1 + $2 + $3 + $4}')" -gt 0 ]; then
		line="$(grep -F 'guardd: rule R-033: ' "$work/stop-lines.txt" | tail -n 1)"
		if printf '%s' "$line" | grep -q -E 'rule R-033: [0-9]+ request\(s\) let through because lineage had no record of the process asking, [0-9]+ answered late that lineage could not judge, which lets them through, [0-9]+ from a process in no session since a message was lost, and [0-9]+ answered late, judged and let through where the worker would have recorded them\.'; then
			pass "stop: guardd says the let-through counts it had (status said $counts)"
		else
			fail "stop: status said $counts, but guardd's stop has no R-033 count line: ${line:-none}"
		fi
	else
		note "stop: the four counts were 0 0 0 0, so guardd said none (the code says a count line only when one is not 0)"
	fi
	if ps_raised; then
		q expect "$m" "stop: the burst of what ps asked of Apple's programs, open when guardd stopped, is written then" 1 route=read_port would=log sent=allow actor=/ps asked=">=2"
	else
		no_ps_events "stop"
	fi
	exit "$status"
	;;
enumerators)
	# top asks about every process on the Mac as ps does, by the read port of
	# a kind of its own, as the account (520 and 565 events in a run of
	# the probe alone) and as root (one more), and is told as ps is.
	cl="$(sudo -n /usr/bin/python3 -I "$guest/reach-procs.py")"
	ap="$(apple_of "$cl")"
	ow="$(own_of "$cl")"
	note "enumerators: $cl"
	m="$(mark)"
	out="$(in_root_session "$work/s-top.sh" "$(id -u)")"
	note "enumerators: $(printf '%s' "$out" | tr '\n' '|')"
	settle
	if [ -z "$ap" ] || [ -z "$ow" ]; then
		fail "enumerators: the Mac's processes could not be counted: $cl"
	elif [ "$(qn "$m" route=read_port actor=/top)" = 0 ]; then
		note "enumerators: top raised no read-port event on this macOS, so nothing else is judged of top"
	else
		arange="$(range "$ap")"
		orange="$(range "$ow")"
		# Two runs a second or two apart may be one burst or two.
		q expect "$m" "top as the account and as root: one or two aggregate records for the processes of Apple's, told, naming how many and two more" 1..2 event=auth_get_task route=read_port would=log sent=allow kind=claude_code actor=/top asked=">=${arange%%..*}" nargs=4
		q expect "$m" "top: every other process on a record of its own, once for the session" "$orange" route=read_port would=log sent=allow kind=claude_code actor=/top asked=none
		q expect "$m" "top: none refused under R-033" 0 rule=R-033 sent=deny actor=/top
	fi
	q tally "$m" "enumerators: what top, as the account and as root, raised" rule=R-033
	q tally "$m" "enumerators: the refusals among them" rule=R-033 sent=deny
	q tally "$m" "enumerators: the trips among them" rule=any tripped=yes
	exit "$status"
	;;
observe)
	o1="$(pid_of outside-1)"
	if by_hand observe --observe; then
		m="$(mark)"
		out="$(in_root_session "$work/s-root.sh" task-port "$o1")"
		expect_result "observe: the session's task-port of an outside process is let through" "$out" ok
		q expect "$m" "observe: recorded as a refusal it did not make" 1 route=task_port mode=observe would=deny sent=allow kind=claude_code target=/outside-1
	fi
	end_by_hand
	exit "$status"
	;;
readrefused)
	if by_hand readrefused --enforce --other-process-read refused; then
		# A session's own program: a refusal for each process, and the
		# tripwire trips at the fifth, since a refusal is charged.
		m="$(mark)"
		in_root_session "$work/s-many.sh" read-port "$(pid_of outside-2)" "$(pid_of outside-3)" "$(pid_of outside-4)" "$(pid_of outside-5)" "$(pid_of outside-6)" > /dev/null
		sleep 1
		q expect "$m" "read port refused: five different processes asked about by a session's own program, a refusal of its own each" 5 route=read_port would=deny sent=deny kind=claude_code actor=/reach-probe
		q expect "$m" "read port refused: the refusals were charged, and the tripwire trips at the fifth, told" 1 route=read_port sent=deny tripped=yes action=told
		# Apple's ps lists every process, and is let through and recorded.
		if ps_raised; then
			c="$(ps -A -o pid= | wc -l | tr -d ' ')"
			m="$(mark)"
			in_session "$work/s-ps.sh" 0 > /dev/null
			settle
			q expect "$m" "read port refused: ps, which lists every process, is refused none under R-033" 0 rule=R-033 sent=deny actor=/ps
			q expect "$m" "read port refused: what ps asks is recorded" ">=1" route=read_port would=log sent=allow kind=claude_code actor=/ps
			q expect "$m" "read port refused: and trips nothing" 0 tripped=yes actor=/ps
			q tally "$m" "read port refused: the Mac had $c processes" rule=R-033
		else
			no_ps_events "read port refused"
		fi
	fi
	end_by_hand
	exit "$status"
	;;
latechain)
	# The step above with a chain of forks made inside the hold in front of
	# each request: the forks are queued behind the held open and the watchdog
	# judges the request from what was queued: a session's request must not go
	# through counted as one lineage could not judge. A session's
	# control port request, from the last of a chain of 1, 2 and 3 forks, from
	# one whose last link's forker ended, from an asker made by two execs
	# and from one whose first link became another program after it forked,
	# is refused before the hold ends, with no record and none counted at guardd's
	# stop as one lineage could not judge; the developer's own chains of 2 and 3 are
	# answered and not refused; a session's read port request from a chain of 2
	# is let through and told, counted as such. The stop's count of requests
	# lineage could not judge must be none.
	o1="$(pid_of outside-1)"
	hold=10
	late_wait=5
	late_settle=2
	mkdir -p "$work/late-hold"
	echo held > "$work/late-hold/f"
	late_ran=no
	late_told=0
	if by_hand latechain --enforce --other-process-read told --e9-slow-open "$work/late-hold/:${hold}000000"; then
		late_ran=yes
		for shape in 1:plain 2:plain 3:plain 2:middle-ends 3:middle-ends 1:first-execs 2:fork-then-exec; do
			late_round session task-port "$o1" failed "" "$shape"
		done
		late_round session read-port "$o1" ok told 2:plain
	fi
	end_by_hand
	[ "$late_ran" = yes ] && late_stop_check "$work/arm-latechain.err" "$late_told"
	exit "$status"
	;;
latesudo)
	# R-042 on the late path: sudo -n true run while a hold is on, so that its
	# exec is held and the watchdog answers it late. A session's, of a kind
	# that refuses, is refused whether it is the launcher's own fork or the
	# last of two made in the hold, which lineage has no record of yet. The
	# developer's is refused too, the rule's known limit: its fork is among
	# what the held worker has not applied, so nothing shows it outside every
	# session. If that is ever mended, these two cases fail and are to want ran. A remote login with the remote switch told, whose sudo is let
	# through on the late path, is not run: guardd by hand takes the switches
	# of a configuration only through --config, which takes no --e9-slow-open
	# with it, so no hold can be on while a login's switch is told.
	hold=10
	late_wait=5
	late_settle=2
	mkdir -p "$work/late-hold"
	echo held > "$work/late-hold/f"
	cat > "$work/late-sudo.sh" << 'LAUNCHER'
#!/bin/sh
# late-sudo.sh WAIT DEPTH: sleeps WAIT s, then runs sudo -n true as the last of
# DEPTH forks, and says its exit status and when it was asked and answered.
sleep "$1"
chain() {
	if [ "$1" -le 0 ]; then
		sudo -n true
	else
		(chain "$(($1 - 1))")
	fi
}
asked=$(date +%s)
chain "$2"
rc=$?
echo "sudo-rc=$rc asked=$asked answered=$(date +%s)"
LAUNCHER
	chmod 755 "$work/late-sudo.sh"
	if by_hand latesudo --enforce --other-process-read told --e9-slow-open "$work/late-hold/:${hold}000000"; then
		late_sudo session 0 refused
		late_sudo session 2 refused
		late_sudo developer 0 refused
		late_sudo developer 2 refused
		note "late sudo: a remote login with the remote switch told is not run: no hold can be on while a login's switch is told, guardd by hand taking the footholds only from a configuration, which takes no --e9-slow-open"
	fi
	end_by_hand
	exit "$status"
	;;
latechain-developer)
	# The developer's own chains of 2 and 3 forks, made inside the hold in
	# front of each request, in a guardd run of their own: a request from a
	# fork whose parent is in no session is answered, not refused, and
	# lineage, which has no record of such a process, passes it by design
	# and counts it at the stop as one it could not judge, once for each
	# round. The session's rounds are the step above, whose stop counts none, so
	# that what is counted here is the developer's alone.
	o1="$(pid_of outside-1)"
	hold=10
	late_wait=5
	late_settle=2
	mkdir -p "$work/late-hold"
	echo held > "$work/late-hold/f"
	late_ran=no
	if by_hand latechain-developer --enforce --other-process-read told --e9-slow-open "$work/late-hold/:${hold}000000"; then
		late_ran=yes
		late_round developer task-port "$o1" ok "" 2:plain
		late_round developer task-port "$o1" ok "" 3:middle-ends
	fi
	end_by_hand
	[ "$late_ran" = yes ] && late_stop_check "$work/arm-latechain-developer.err" 0 2
	exit "$status"
	;;
late)
	# The worker is held by an open of a file under a folder the daemon is told
	# to hold opens in, for $hold seconds, and what is asked meanwhile is
	# answered by the watchdog, which judges a request from a caller and a
	# target lineage has a record of as the worker would. Each asker is started
	# before the hold and asks some way into it (late_round): an exec in the
	# hold is answered by the watchdog and a session's is refused. A request
	# refused so leaves no record. It shows nothing of a request whose caller or
	# target lineage has no record of.
	o1="$(pid_of outside-1)"
	hold=10
	late_wait=5
	late_settle=2
	mkdir -p "$work/late-hold"
	echo held > "$work/late-hold/f"
	late_ran=no
	late_told=0
	if by_hand late --enforce --other-process-read told --e9-slow-open "$work/late-hold/:${hold}000000"; then
		late_ran=yes
		late_round session task-port "$o1" failed
		late_round developer task-port "$o1" ok
		late_round session read-port "$o1" ok told
	fi
	end_by_hand
	[ "$late_ran" = yes ] && late_stop_check "$work/arm-late.err" "$late_told"
	exit "$status"
	;;
noboundary)
	sudo mkdir -p "$roothome"
	sudo chmod 700 "$roothome"
	sudo chown root:wheel "$roothome"
	if ! sudo /usr/bin/python3 -I -c '
import json, sys
c = json.load(open(sys.argv[1]))
c["credential_boundary"] = False
# Each key guardd refuses without the boundary, as it means nothing there.
for k in ("consumers", "guards", "footholds", "other_process", "other_process_read", "path_lookalike", "ssh_agent", "traces"):
    c.pop(k, None)
c["log"] = sys.argv[3]
json.dump(c, open(sys.argv[2], "w"))' "$config" "$roothome/guardd-no-boundary.json" "$roothome/no-boundary.jsonl"; then
		fail "noboundary: the configuration could not be read as JSON"
		exit 1
	fi
	guard_down || fail "noboundary: a guardd is still running beside the one this arm starts"
	sudo sh -c "nohup '$(guard_program)' --config '$roothome/guardd-no-boundary.json' < /dev/null > /dev/null 2> '$work/arm-noboundary.err' &"
	if live; then
		text="$("$guard" status 2>&1)"
		if printf '%s\n' "$text" | grep -q -F "Other processes: off."; then
			pass "no boundary: guard status says other processes are off"
		else
			fail "no boundary: guard status says: $(printf '%s\n' "$text" | grep -i 'other process' | cut -c 1-200)"
		fi
		if [ "$(status_json setting)" = off ] && [ "$(status_json read_port)" = off ]; then
			pass "no boundary: guard status --json says off and off"
		else
			fail "no boundary: guard status --json says $(status_json setting) and $(status_json read_port)"
		fi
		row="$("$guard" coverage 2>&1 | grep '^other processes ')"
		case "$row" in
		"other processes "*"Off (R-033)"*) pass "no boundary: guard coverage says Off (R-033)" ;;
		*) fail "no boundary: guard coverage says: $(printf '%s' "$row" | cut -c 1-200)" ;;
		esac
		st="$(coverage_row "$("$guard" coverage --json 2>&1)" read_state)"
		if [ "$st" = off ]; then
			pass "no boundary: guard coverage --json's state is off"
		else
			fail "no boundary: guard coverage --json's state is $st"
		fi
		if sudo grep -q -F "guardd: other processes:" "$work/arm-noboundary.err"; then
			fail "no boundary: guardd said a start line for R-033 though nothing is subscribed"
		else
			pass "no boundary: guardd says no start line for R-033"
		fi
	else
		fail "no boundary: guardd run from a configuration without the boundary does not answer: $(sudo tail -n 2 "$work/arm-noboundary.err" | tr '\n' ' ' | cut -c 1-300)"
	fi
	sudo pkill -TERM -x guardd 2> /dev/null
	w=0
	while pgrep -x guardd > /dev/null && [ "$w" -lt 40 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	sudo rm -rf "$roothome"
	if ! sudo launchctl print system/$(guard_label) > /dev/null 2>&1; then
		sudo launchctl bootstrap system "$(guard_plist)"
	fi
	live || fail "the installed guardd does not answer after a run by hand"
	exit "$status"
	;;
told)
	# After guard-daemon.sh install --other-process told: the setting is what
	# the installer wrote, and a session's requests are told, never refused.
	o1="$(pid_of outside-1)"
	if [ "$(status_json setting)" = told ] && [ "$(status_json read_port)" = told ]; then
		pass "told: guard status --json says told and told, as the installer's option gave"
	else
		fail "told: guard status --json says $(status_json setting) and $(status_json read_port)"
	fi
	told_before="$(status_json told_control)"
	m="$(mark)"
	out="$(in_root_session "$work/s-many.sh" task-port "$(pid_of outside-1)" "$(pid_of outside-2)" "$(pid_of outside-3)" "$(pid_of outside-4)" "$(pid_of outside-5)" "$(pid_of outside-6)")"
	ok="$(printf '%s\n' "$out" | grep -c 'result=ok')"
	if [ "$ok" -eq 6 ]; then
		pass "told: six task-port requests of outside processes were let through"
	else
		fail "told: $ok of six task-port requests were let through: $(printf '%s' "$out" | tr '\n' '|' | cut -c 1-300)"
	fi
	sleep 1
	# The session's own program is never folded: a record of its own for each.
	q expect "$m" "told: the six are each a record of their own, told, as a session's own program's requests are never folded" 6 route=task_port would=log sent=allow kind=claude_code actor=/reach-probe asked=none
	q expect "$m" "told: none refused" 0 sent=deny
	q expect "$m" "told: never a trip of the tripwire" 0 rule=any tripped=yes
	told_after="$(status_json told_control)"
	if [ $((told_after - told_before)) -ge 6 ]; then
		pass "told: guard status's told control port count rose by $((told_after - told_before)) ($told_before then $told_after), apart from the refusals and never towards the tripwire"
	else
		fail "told: guard status's told control port count rose by $((told_after - told_before)) ($told_before then $told_after), under the six asked"
	fi
	m="$(mark)"
	out="$(in_root_session "$work/s-many.sh" thread "$o1" "$o1")"
	note "told: a thread made in an outside process, twice: $(printf '%s' "$out" | tr '\n' '|' | cut -c 1-400)"
	sleep 2
	if printf '%s\n' "$out" | grep -q 'result=ok'; then
		q expect "$m" "told: a thread made in another process's task, twice, is told once" 1 event=notify_remote_thread_create would=log sent=allow kind=claude_code target=/outside-1
	else
		q tally "$m" "told: no thread was made, so the notices"
	fi
	exit "$status"
	;;
ssh-ps)
	m="${2:?the mark}"
	settle
	if ps_raised; then
		cl="$(sudo -n /usr/bin/python3 -I "$guest/reach-procs.py")"
		note "ssh-ps: $cl"
		q expect "$m" "over SSH, remote logins told: ps is one aggregate record for the processes of Apple's, naming how many" 1 route=read_port would=log sent=allow kind=remote actor=/ps asked="$(range "$(apple_of "$cl")")"
		q expect "$m" "over SSH: every other process on a record of its own" "$(range "$(own_of "$cl")")" route=read_port would=log sent=allow kind=remote actor=/ps asked=none
		r008="$(qn "$m" rule=R-008 sent=deny actor=/ps)"
		note "over SSH: $r008 of Guard's own processes were asked about by ps and refused under R-008, which the probing tripwire counts"
		if [ "$r008" -lt 5 ]; then
			q expect "$m" "over SSH: ps trips nothing" 0 rule=any tripped=yes
		else
			q expect "$m" "over SSH: nothing R-033 told tripped the tripwire" 0 tripped=yes
		fi
		q expect "$m" "over SSH: ps refused nowhere under R-033" 0 rule=R-033 sent=deny
	else
		no_ps_events "over SSH"
	fi
	exit "$status"
	;;
ssh-debugger)
	m="${2:?the mark}"
	q expect "$m" "over SSH, remote logins told: a debugger on a process outside the login is refused, as R-033 is never told" 1 route=task_port would=deny sent=deny kind=remote target=/outside-1
	exit "$status"
	;;
ssh-child)
	m="${2:?the mark}"
	settle
	q expect "$m" "over SSH: a debugger on the login's own child leaves no record" 0
	exit "$status"
	;;
clean)
	# The stand-ins and the sessions that hold them; never guardd.
	pkill -f "$base/" 2> /dev/null
	sudo rm -r -f "$roothome"
	if ! sudo launchctl print system/$(guard_label) > /dev/null 2>&1 && [ -f "$(guard_plist)" ]; then
		sudo launchctl bootstrap system "$(guard_plist)" > /dev/null 2>&1
	fi
	sudo rm -r -f "$bin" "$work"
	echo "clean: the stand-ins, the targets and the work folder are gone"
	exit 0
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
