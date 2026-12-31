#!/bin/sh
# Waits by a deadline on a clock that only goes forward, for the handover
# check's guest scripts (scripts/vm/test-handover-early.sh runs it on the
# host). Sourced, not run: it defines functions and nothing else. A deadline is
# a time in seconds on perl's monotonic clock, the same in every process, so
# that two processes given one deadline give up together, and a wait never
# runs on past it because each try took longer than its sleep.

# mono_after SECONDS: the time SECONDS from now.
mono_after() { /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC -e 'printf "%.3f\n", clock_gettime(CLOCK_MONOTONIC) + $ARGV[0]' "$1"; }
# mono_plus TIME SECONDS: TIME and SECONDS added.
mono_plus() { /usr/bin/perl -e 'printf "%.3f\n", $ARGV[0] + $ARGV[1]' "$1" "$2"; }
# mono_reached TIME: exit 0 if now is TIME or later, 1 if it is not yet.
mono_reached() { /usr/bin/perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC -e 'exit(clock_gettime(CLOCK_MONOTONIC) >= $ARGV[0] ? 0 : 1)' "$1"; }
# wait_by DEADLINE CONDITION...: CONDITION before DEADLINE, tried every 0.2 s.
# A clock that cannot be read ends the wait.
wait_by() {
	w_by="$1"
	shift
	until "$@"; do
		mono_reached "$w_by"
		[ "$?" -eq 1 ] || return 1
		sleep 0.2
	done
}
