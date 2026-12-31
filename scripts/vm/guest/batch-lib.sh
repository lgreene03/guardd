#!/bin/sh
# What the guest scripts of the input, volume and system settings probes and
# checks share (input-probe.sh, volume-probe.sh, system-settings-probe.sh and
# input.sh, volume.sh, system-settings.sh): to be sourced, not run. The
# caller sets `base` (its folder, which holds facts, results and work) and
# `guest` (the folder of these scripts) first. Nothing runs until a function
# is called. A probe writes lines "fact: KEY = VALUE" to $base/facts and
# judges nothing; a check writes lines "pass: ", "FAIL: " and "note: " to
# $base/results, a note being a record that is not judged.

: "${base:?the caller sets base}"
: "${guest:?the caller sets guest}"
facts="$base/facts"
res="$base/results"
work="$base/work"
agent="$base/agent-sh"
decisions="${GUARD_DECISIONS:-/Library/Logs/Guard/decisions.jsonl}"
query="$guest/deputy-probe-query.py"
fieldq="$guest/probe-fields.py"
status="${status:-0}"

say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
note() { say "note: $*"; }
fact() { echo "fact: $1 = $2" | tee -a "$facts"; }
# A fault of the harness itself, in a probe's facts: a tool that would not
# start, never a finding.
harness_fail() {
	echo "FAIL: $*" | tee -a "$facts"
	status=1
}
# q STEP ARG...: deputy-probe-query.py's step, its facts kept; qf, this
# batch's own.
q() { /usr/bin/python3 -I "$query" "$@" | tee -a "$facts"; }
qf() { /usr/bin/python3 -I "$fieldq" "$@" | tee -a "$facts"; }
detach() { perl -MPOSIX -e 'exit 0 if fork; POSIX::setsid(); open STDIN, "</dev/null"; open STDOUT, ">/dev/null"; open STDERR, ">&STDOUT"; exec @ARGV' "$@"; }
# wait_for FILE: whether FILE has content within 20 s.
wait_for() {
	w=0
	until [ -s "$1" ] || [ "$w" -ge 80 ]; do
		sleep 0.25
		w=$((w + 1))
	done
	[ -s "$1" ]
}

# run_as WHO LABEL SECONDS COMMAND...: the stand-in session's shell, as the
# account or as root through sudo, runs COMMAND for at most SECONDS; its pid,
# times and exit are kept as a line LABEL|PID|START|END|EXIT in $work/runs.txt
# and what it printed in $work/run-LABEL.out.
run_as() {
	r_who=$1
	r_label=$2
	r_secs=$3
	shift 3
	rm -f "$work/root.pid"
	r0="$(date +%s)"
	if [ "$r_who" = root ]; then
		sudo -n "$agent" -c 'echo $$ > "$1"; shift; exec perl -e "alarm shift; exec @ARGV" "$@"' sh "$work/root.pid" "$r_secs" "$@" > "$work/run-$r_label.out" 2>&1
	else
		"$agent" -c 'echo $$ > "$1"; shift; exec perl -e "alarm shift; exec @ARGV" "$@"' sh "$work/root.pid" "$r_secs" "$@" > "$work/run-$r_label.out" 2>&1
	fi
	r_rc=$?
	echo "$r_label|$(cat "$work/root.pid" 2> /dev/null)|$r0|$(date +%s)|$r_rc" >> "$work/runs.txt"
}

# cap_start NAME EVENT...: eslogger writes the events it knows, with forks
# and exits, to $work/NAME.jsonl; an event it does not know is said as a fact
# and left out. A capture with nothing in it after 30 s is a fault of the
# harness.
cap_start() {
	c_name=$1
	shift
	c_events="fork exit"
	for e in "$@"; do
		if grep -q -w "$e" "$work/events.txt" 2> /dev/null; then
			c_events="$c_events $e"
		else
			fact "$c_name.eslogger knows $e" no
		fi
	done
	fact "$c_name.eslogger events" "$c_events"
	rm -f "$work/$c_name.jsonl" "$work/$c_name.err"
	# shellcheck disable=SC2086 # c_events is a list of names.
	detach sudo -n sh -c "exec eslogger $c_events > '$work/$c_name.jsonl' 2> '$work/$c_name.err'"
	w=0
	until sudo test -s "$work/$c_name.jsonl" || [ "$w" -ge 120 ]; do
		sleep 0.25
		w=$((w + 1))
	done
	sudo test -s "$work/$c_name.jsonl" || harness_fail "$c_name: eslogger wrote nothing in 30 s: $(sudo head -c 300 "$work/$c_name.err" 2> /dev/null | tr '\n' ' ')"
	sleep 2
}
# cap_stop NAME: eslogger stopped (SIGTERM, which it answers by flushing), the
# capture made readable and kept without the environments an exec carries,
# and what it holds counted.
cap_stop() {
	sleep 2
	sudo -n pkill -TERM -x eslogger
	w=0
	while pgrep -x eslogger > /dev/null && [ "$w" -lt 40 ]; do
		sleep 0.5
		w=$((w + 1))
	done
	pgrep -x eslogger > /dev/null && harness_fail "$1: eslogger did not stop"
	sudo chmod 644 "$work/$1.jsonl" 2> /dev/null
	fact "$1.capture" "$(wc -l < "$work/$1.jsonl" | tr -d ' ') messages"
	/usr/bin/python3 -I "$query" scrub "$work/$1.jsonl" "$work/$1.scrubbed.jsonl" > /dev/null
}

# The decision log, by line: a mark before a step, and what the step added.
log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions" 2> /dev/null
	fi
}
# recorded MARK RULE WOULD SENT PATTERN: whether a record since MARK is under
# RULE, would WOULD (log or deny), sent SENT (allow or deny), from a session,
# and holds PATTERN.
recorded() {
	log_since "$1" | grep -F "\"rule\":\"$2\"" | grep -F "\"would\":\"$3\"" | grep -F "\"sent\":\"$4\"" | grep -F '"agent":{' | grep -F -q -- "$5"
}
# recorded_count MARK RULE WOULD SENT PATTERN: how many.
recorded_count() {
	log_since "$1" | grep -F "\"rule\":\"$2\"" | grep -F "\"would\":\"$3\"" | grep -F "\"sent\":\"$4\"" | grep -F '"agent":{' | grep -F -c -- "$5" || true
}
# from_developer MARK RULE: whether any record since MARK under RULE has no
# session in it, as the developer's own run would leave.
from_developer() {
	log_since "$1" | grep -F "\"rule\":\"$2\"" | grep -F -q '"agent":null'
}
# bounded COMMAND...: COMMAND's output, standard error with it, of which the
# last 64 KiB is kept and no more than 16 MiB is read: a tool that prints
# without end (`sudo csrutil disable` did, in the macOS VMs) filled a shell's
# memory in a command substitution and ended the run (bash: xrealloc: cannot
# allocate) with no line of the case's own to say which. Past the bound the
# reader ends, the writer ends on its closed pipe, and what was kept says so.
bounded() {
	"$@" 2>&1 | /usr/bin/perl -e '$keep = 65536; $cap = 16777216; $n = 0; $buf = "";
		while (($r = sysread(STDIN, $b, 65536)) > 0) { $n += $r; $buf .= $b; $buf = substr($buf, -$keep) if length($buf) > $keep; last if $n >= $cap; }
		print $buf; print "\n(output cut: more than $cap bytes were being written)\n" if $n >= $cap;'
}
# in_session COMMAND: COMMAND from the stand-in session, its output and its
# exit status last. as_developer: the same outside every session.
in_session() { (cd "$base" && bounded "$agent" -c "$1; echo \"exit \$?\""); }
# in_root_session COMMAND: as in_session, for a session that is already root:
# the stand-in started under sudo from outside every session, since a session
# cannot become root by running sudo (R-042 kills it at its exec).
in_root_session() { (cd "$base" && bounded sudo -n "$agent" -c "$1; echo \"exit \$?\""); }
as_developer() { bounded /bin/sh -c "$1; echo \"exit \$?\""; }
exit_of() { printf '%s\n' "$1" | tail -n 1 | sed -n 's/^exit //p'; }
# in_script COMMAND: the same from a stand-in install script's session, npm's
# lifecycle variable set on the shell that runs it.
in_script() { (cd "$base" && /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$1; echo \"exit \$?\"") 2>&1; }
# ended_as WANT EXIT OUTPUT: whether a run ended as WANT says: ran, exit 0;
# refused, an exit that is not 0; unrefused, an output that does not say the
# system refused it, for a program that may fail for its own reasons in a VM
# that has no screen, microphone or camera.
ended_as() {
	case $1 in
	ran) [ "$2" = 0 ] ;;
	refused) [ -n "$2" ] && [ "$2" != 0 ] ;;
	unrefused) ! printf '%s' "$3" | grep -q 'Operation not permitted' ;;
	*) return 2 ;;
	esac
}
# paired NAME RULE WOULD SENT PATTERN RUNNER SESSION_COMMAND DEVELOPER_COMMAND
# WANT CONTROL_WANT: the session's COMMAND, run by RUNNER (in_session or
# in_script), ends as WANT says and leaves a record under RULE as WOULD and
# SENT say holding PATTERN; then the developer's own run of DEVELOPER_COMMAND,
# at once, as the control, ends as CONTROL_WANT says and leaves no record
# under RULE of a session's.
paired() {
	p_name=$1 p_rule=$2 p_would=$3 p_sent=$4 p_pattern=$5 p_runner=$6 p_want=$9 p_cwant=${10}
	p_mark="$(log_mark)"
	p_out="$($p_runner "$7")"
	sleep 1
	p_rc="$(exit_of "$p_out")"
	if ended_as "$p_want" "$p_rc" "$p_out" && recorded "$p_mark" "$p_rule" "$p_would" "$p_sent" "$p_pattern"; then
		pass "$p_name: the session's run is $p_would under $p_rule, recorded"
	else
		fail "$p_name: the session's run was not $p_would under $p_rule as it should be (exit ${p_rc:-none}): $(printf '%s' "$p_out" | tr '\n' ' ' | cut -c 1-200)"
		note "$p_name: its records: $(log_since "$p_mark" | grep -F "\"rule\":\"$p_rule\"" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	fi
	c_mark="$(log_mark)"
	c_out="$(as_developer "$8")"
	sleep 1
	if ended_as "$p_cwant" "$(exit_of "$c_out")" "$c_out" && ! log_since "$c_mark" | grep -F "\"rule\":\"$p_rule\"" | grep -F -q '"agent":{'; then
		pass "$p_name: the developer's own run, the control, was not refused and left no session's record under $p_rule"
	else
		fail "$p_name: the developer's own run, the control, did not run clean (exit $(exit_of "$c_out")): $(printf '%s' "$c_out" | tr '\n' ' ' | cut -c 1-200)"
	fi
}
# refused_pair NAME RULE PATTERN SESSION_COMMAND CONTROL_COMMAND STATE_COMMAND
# RESTORE_COMMAND: for a change that must be shown not to have been made.
# STATE_COMMAND prints what the change would alter, before and after the
# session's SESSION_COMMAND (run by a session that is already root, with no
# sudo in it), which is refused under RULE with a record holding PATTERN, and leaves the state as it
# was; then the developer's own CONTROL_COMMAND, at once, ends as no refusal
# and leaves no record of a session's under RULE; RESTORE_COMMAND, run last
# whatever happened, puts back what the control changed.
refused_pair() {
	rp_name=$1 rp_rule=$2 rp_pattern=$3
	rp_before="$(/bin/sh -c "$6" 2>&1)"
	rp_mark="$(log_mark)"
	rp_out="$(in_root_session "$4")"
	sleep 1
	rp_rc="$(exit_of "$rp_out")"
	if ended_as refused "$rp_rc" "$rp_out" && recorded "$rp_mark" "$rp_rule" deny deny "$rp_pattern"; then
		pass "$rp_name: the session's run is refused under $rp_rule, recorded"
	else
		fail "$rp_name: the session's run was not refused under $rp_rule as it should be (exit ${rp_rc:-none}): $(printf '%s' "$rp_out" | tr '\n' ' ' | cut -c 1-200)"
		note "$rp_name: its records: $(log_since "$rp_mark" | grep -F "\"rule\":\"$rp_rule\"" | head -n 2 | cut -c 1-300 | tr '\n' ' ')"
	fi
	rp_after="$(/bin/sh -c "$6" 2>&1)"
	if [ "$rp_before" = "$rp_after" ]; then
		pass "$rp_name: nothing was changed: $(printf '%s' "$rp_after" | tr '\n' ' ' | cut -c 1-100)"
	else
		fail "$rp_name: the refused run changed something: before '$(printf '%s' "$rp_before" | tr '\n' ' ' | cut -c 1-100)', after '$(printf '%s' "$rp_after" | tr '\n' ' ' | cut -c 1-100)'"
	fi
	rp_cmark="$(log_mark)"
	rp_cout="$(as_developer "$5")"
	sleep 1
	if ended_as unrefused "$(exit_of "$rp_cout")" "$rp_cout" && ! log_since "$rp_cmark" | grep -F "\"rule\":\"$rp_rule\"" | grep -F -q '"agent":{'; then
		pass "$rp_name: the developer's own run, the control, was not refused and left no session's record under $rp_rule"
	else
		fail "$rp_name: the developer's own run, the control, did not run clean (exit $(exit_of "$rp_cout")): $(printf '%s' "$rp_cout" | tr '\n' ' ' | cut -c 1-200)"
	fi
	/bin/sh -c "$7" > /dev/null 2>&1
}
# let_through NAME RULE COMMAND: a read verb, COMMAND run by a session that
# is already root, is not refused and leaves no record under RULE.
let_through() {
	lt_mark="$(log_mark)"
	lt_out="$(in_root_session "$3")"
	sleep 1
	if ended_as unrefused "$(exit_of "$lt_out")" "$lt_out" && ! log_since "$lt_mark" | grep -F "\"rule\":\"$2\"" | grep -F -q '"agent":{'; then
		pass "$1: let through, nothing recorded under $2"
	else
		fail "$1: refused or recorded under $2 (exit $(exit_of "$lt_out")): $(printf '%s' "$lt_out" | tr '\n' ' ' | cut -c 1-200)"
	fi
}
