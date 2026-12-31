#!/bin/sh
# The early case of handover.sh, kept apart so that a host test can run it with
# stand-ins for what it asks of the guest (scripts/vm/test-handover-early.sh).
# Sourced, not run: it defines early_case and its helpers and nothing else.
#
# early_case [SECONDS]: a shadow is started by the root shell that starts a
# signaller, which sends it SIGUSR1 the moment its log says it is one. The log
# says whether that order was early, a dropped line before the ready line, or
# late, a taken line after it. A late order tested no early order: the shadow
# promoted, so the attempt's own window of the probes is judged, the probes are
# ended, and only then is slot a's daemon put back, and the case tries again,
# up to EARLY_TRIES times. Each attempt has its own probes and its own folder,
# early-N, so that the put-back, in which nothing enforces for a moment, is in
# no window that is judged. With SECONDS, a positive whole number, the first
# attempt's signal is delayed by that long so that the late path is run on
# purpose, and the case fails unless the shadow's log shows that attempt came
# out late; only this check does so, never guardd. The signaller and the case
# wait to one deadline, EARLY_WAIT seconds from the shadow's start, the case
# EARLY_GRACE seconds longer, so that "no signal was sent" is said only when the
# signaller said so. The case fails if no attempt was early, if the log says an
# order was dropped and taken though one was sent, or if it says neither, and
# every way it fails ends as it ends when it passes: the shadow ended, the
# attempt's probes ended and judged, slot a's daemon put back, and the
# signaller ended, if it is still there. The delay is at most EARLY_SETTLE less
# EARLY_MARGIN seconds, so that the order comes while the case still waits for it.

# stop_signaller FILE: the signaller whose process id FILE holds, ended, if the
# process is still one.
stop_signaller() {
	ss_pid="$(sudo -n cat "$1" 2> /dev/null)"
	case "$ss_pid" in
	'' | *[!0-9]*) return 0 ;;
	esac
	if ps -o command= -p "$ss_pid" 2> /dev/null | grep -q -F signal.pl; then
		sudo -n kill "$ss_pid" 2> /dev/null
	fi
	return 0
}
# stop_signallers DIR: every signaller whose process id is in a file under DIR.
stop_signallers() {
	for ss_file in $(sudo -n find "$1" -name b.err.pid 2> /dev/null); do
		stop_signaller "$ss_file"
	done
}

# early_no_signal: the signaller ended without sending a signal.
early_no_signal() { [ "$(early_signal_state)" = none ]; }
# early_ready_or_unsent: the shadow says it can be promoted, or no signal will be
# sent, so that nothing more is waited for.
early_ready_or_unsent() { shadow_promotable || early_no_signal; }

# early_end: the case fails with the guest as it was found.
early_end() {
	stop_signaller "$bd/b.err.pid"
	stop_shadow "$d/b.err"
	probes_end
	probes_judge
	reset_a
	exit 1
}

early_case() {
	need_slot_a
	e_late="${1:-}"
	case "$e_late" in
	*[!0-9]* | 0*)
		fail "early: the delay asked for, '$e_late', is not a positive whole number of seconds"
		exit 1
		;;
	esac
	if [ -n "$e_late" ] && [ "$e_late" -gt $((EARLY_SETTLE - EARLY_MARGIN)) ]; then
		fail "early: the delay asked for, $e_late s, is more than the $((EARLY_SETTLE - EARLY_MARGIN)) s that the case's wait of $EARLY_SETTLE s for the order allows"
		exit 1
	fi
	apid="$(a_pid)"
	a_run="$(status_of socket | awk '{print $3}')"
	e_try=0
	e_early=no
	e_delay="${e_late:-0}"
	while [ "$e_try" -lt "$EARLY_TRIES" ]; do
		e_try=$((e_try + 1))
		probes_start early "early-$e_try"
		places > "$d/places-before"
		pendings > "$d/pend-before"
		e_mark="$(lines_of "$err")"
		mark_event shadow-starting
		e_until="$(mono_after "$EARLY_WAIT")"
		spawn_shadow_early early "$e_delay" "$e_until"
		e_delay=0
		wait_by "$(mono_plus "$e_until" "$EARLY_GRACE")" early_ready_or_unsent
		if ! shadow_promotable; then
			case "$(early_signal_state)" in
			none) fail "early: attempt $e_try: no signal was sent, since the shadow's log never said it is a shadow within $EARLY_WAIT s, and it did not say it can be promoted: $(sudo -n tail -n 3 "$bd/b.err" | tr '\n' '|')" ;;
			sent) fail "early: attempt $e_try: the shadow did not say within $EARLY_WAIT s that it can be promoted: $(sudo -n tail -n 3 "$bd/b.err" | tr '\n' '|')" ;;
			*) fail "early: attempt $e_try: the shadow did not say within $EARLY_WAIT s that it can be promoted, and the signaller had not ended by then, so whether a signal was sent is not known: $(sudo -n tail -n 3 "$bd/b.err" | tr '\n' '|')" ;;
			esac
			early_end
		fi
		mark_event shadow-ready
		if ! wait_until "$EARLY_SETTLE" order_settled; then
			if early_no_signal; then
				fail "early: attempt $e_try: no signal was sent: the shadow's log never said it is a shadow"
			else
				fail "early: attempt $e_try: the shadow's log says neither that the order was dropped nor that it was taken"
			fi
			early_end
		fi
		if shadow_dropped; then
			if [ "$e_try" -eq 1 ] && [ -n "$e_late" ]; then
				fail "early: attempt 1: the first signal was delayed by $e_late s so that it would come after the shadow said it was ready, and the shadow's log says it was dropped, before it said so, so the retry path was not run; ask for a longer delay"
				early_end
			fi
			e_early=yes
			break
		fi
		if ! shadow_taken_after_ready; then
			fail "early: attempt $e_try: the shadow's log has a taken line and no ready line before it, so it took an order before it said it can be promoted"
			early_end
		fi
		note "early: attempt $e_try of $EARLY_TRIES: the shadow's log places the order after its ready line, so it was taken, which is right, and it tested no early order"
		if [ "$e_try" -eq 1 ] && [ -n "$e_late" ]; then
			pass "early: attempt 1 came out late, as the delay of $e_late s asked: the shadow's log has the order taken after its ready line, so the retry path runs"
		fi
		a_mark="$e_mark"
		if wait_until 30 handed_over; then
			note "early: attempt $e_try: the handover ended, the shadow promoted"
		else
			fail "early: attempt $e_try: the shadow logged that it took the order, but the handover did not end within 30 s"
			early_end
		fi
		stop_signaller "$bd/b.err.pid"
		sudo -n cat "$bd/b.err" > "$d/b.err.late" 2> /dev/null
		sudo -n tail -n "+$((e_mark + 1))" "$err" > "$d/a.err.late" 2> /dev/null
		sleep 3
		probes_end
		probes_judge
		reset_a
		a_run="$(status_of socket | awk '{print $3}')"
	done
	if [ "$e_early" != yes ]; then
		fail "early: none of $EARLY_TRIES attempts sent the order before the shadow said it was ready, so the case tested no early order"
		exit 1
	fi
	note "early: attempt $e_try: the order came before the shadow said it was ready"
	if shadow_taken; then
		fail "early: the shadow logged that it dropped the order and that it took one, though one order was sent"
	fi
	ready_line_ok
	dropped_before_ready
	sleep 4
	not_promoted "$e_mark"
	shadow_shape
	promote_and_judge
	explicit_reads "after the second order"
	sleep 5
	probes_end
	probes_judge
	stop_signaller "$bd/b.err.pid"
	reset_a
	exit "$status"
}
