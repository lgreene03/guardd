#!/bin/bash
# stall-breaker.sh: a dead man's switch for the Ubuntu VM, so that a
# permission daemon that stops answering does not hang the VM until it is
# restarted by hand. Run as root in the guest, never on the host.
#
#   stall-breaker.sh start [--for SECONDS] [--probe FILE] [--timeout SECONDS]
#                          [--every SECONDS] [--target-pid PID]
#   stall-breaker.sh stop
#   stall-breaker.sh status
#
# A fanotify permission daemon that stops reading its events makes every open
# of a file it marks wait for ever, the shell's, sshd's and Tart's guest
# agent's included. So this program, once
# set up, opens nothing on a marked file system itself, runs no other program
# and needs no file it has not opened already: it uses the shell's own
# builtins (read, printf, kill, wait, test) and descriptors it opened while
# the machine still answered. Its whole body is one function, so bash has
# read all of it before it runs.
#
# Every --every seconds, 5 by default, a forked child of its own opens
# --probe, /etc/hostname by default, on the root file system, and writes back
# its sequence number. When the answer has not come within --timeout seconds,
# 30 by default, the machine counts as stalled, and it:
#   1. records each guardd-linux thread's state, wait channel, system call and
#      kernel stack, read from /proc, which fanotify cannot mark;
#   2. sends kill -9 to every guardd-linux, or to --target-pid alone when one
#      is given, as the check of this script gives a stand-in's; a fanotify
#      group's end lets every open waiting on it through;
#   3. if the probe has still not answered after another --timeout, sends
#      kill -9 to every other process holding a fanotify group (its fdinfo
#      says "fanotify flags:"), but never to --target-pid's absence widened
#      past what was asked: with --target-pid it stops at step 2.
# Each step is a line in its log. It goes on watching until --for seconds,
# 7200 by default, have passed or `stop` is run.
#
# Its folder, /dev/shm/stall-breaker, holds its log, its pid, two pipes and
# the stop file. /dev/shm is a tmpfs of its own, which Guard's daemons do not
# mark; start refuses to run if it shares a device with / or /run, which they
# do mark.
set -u
export LC_ALL=C

DIR=/dev/shm/stall-breaker

die() {
	printf 'stall-breaker: %s\n' "$*" >&2
	exit 1
}

usage() {
	printf '%s\n' "usage: stall-breaker.sh start [--for SECONDS] [--probe FILE] [--timeout SECONDS] [--every SECONDS] [--target-pid PID] | stop | status" >&2
	exit 2
}

number() {
	case $1 in '' | *[!0-9]*) die "$2 must be a whole number of seconds, not $1" ;; esac
}

# The watch itself. From its first line on it runs no program and opens no
# file outside /proc and its own folder, which no Guard daemon marks; its
# standard error is /dev/null already, opened by start, so no redirection in
# it opens /dev/null again.
watch() {
	local for_s=$1 probe=$2 timeout=$3 every=$4 target=$5
	local seq=0 got child stalled=no d c t line f p
	exec 3>> "$DIR/log" || exit 1
	exec 4<> "$DIR/sleep" || exit 1
	exec 5<> "$DIR/answer" || exit 1
	printf '%s watch: pid %s, probe %s, timeout %ss, every %ss, for %ss, target %s\n' "$SECONDS" "$BASHPID" "$probe" "$timeout" "$every" "$for_s" "${target:-every guardd-linux}" >&3
	while [ "$SECONDS" -lt "$for_s" ]; do
		if [ -e "$DIR/stop" ]; then
			printf '%s stopped: asked to\n' "$SECONDS" >&3
			break
		fi
		seq=$((seq + 1))
		# The probe: a fork, not a program run, whose one open is the test.
		(: < "$probe" && printf '%s\n' "$seq" >&5) &
		child=$!
		got=""
		while read -r -t "$timeout" -u 5 line; do
			if [ "$line" = "$seq" ]; then
				got=$line
				break
			fi
		done
		if [ -n "$got" ]; then
			wait "$child"
			if [ "$stalled" = yes ]; then
				printf '%s answered again: probe %s\n' "$SECONDS" "$seq" >&3
				stalled=no
			fi
			read -r -t "$every" -u 4 line
			continue
		fi
		stalled=yes
		printf '%s STALLED: probe %s gave no answer in %ss\n' "$SECONDS" "$seq" "$timeout" >&3
		# 1. What each guardd-linux thread was doing, from /proc alone.
		for d in /proc/[0-9]*; do
			c=""
			read -r c < "$d/comm" || continue
			[ "$c" = guardd-linux ] || continue
			for t in "$d"/task/[0-9]*; do
				line=""
				read -r line < "$t/stat"
				printf '%s thread %s stat: %s\n' "$SECONDS" "${t##*/}" "$line" >&3
				line=""
				read -r line < "$t/wchan"
				printf '%s thread %s wchan: %s\n' "$SECONDS" "${t##*/}" "$line" >&3
				line=""
				read -r line < "$t/syscall"
				printf '%s thread %s syscall: %s\n' "$SECONDS" "${t##*/}" "$line" >&3
				while read -r line; do
					printf '%s thread %s stack: %s\n' "$SECONDS" "${t##*/}" "$line" >&3
				done < "$t/stack"
			done
		done
		# 2. Kill the daemon, or the one process the check names.
		if [ -n "$target" ]; then
			kill -9 "$target" && printf '%s killed: pid %s, as asked\n' "$SECONDS" "$target" >&3
		else
			for d in /proc/[0-9]*; do
				c=""
				read -r c < "$d/comm" || continue
				[ "$c" = guardd-linux ] || continue
				kill -9 "${d##*/}" && printf '%s killed: guardd-linux pid %s\n' "$SECONDS" "${d##*/}" >&3
			done
		fi
		got=""
		while read -r -t "$timeout" -u 5 line; do
			if [ "$line" = "$seq" ]; then
				got=$line
				break
			fi
		done
		if [ -n "$got" ]; then
			wait "$child"
			printf '%s answered again after the kill: probe %s\n' "$SECONDS" "$seq" >&3
			stalled=no
			continue
		fi
		# 3. Any other holder of a fanotify group, unless the check named one.
		if [ -n "$target" ]; then
			printf '%s still stalled after killing pid %s; nothing more is killed\n' "$SECONDS" "$target" >&3
			continue
		fi
		for d in /proc/[0-9]*; do
			p=${d##*/}
			[ "$p" = "$BASHPID" ] && continue
			for f in "$d"/fdinfo/[0-9]*; do
				while read -r line; do
					case $line in
					"fanotify flags:"*)
						kill -9 "$p" && printf '%s killed: pid %s, which holds a fanotify group\n' "$SECONDS" "$p" >&3
						break 2
						;;
					esac
				done < "$f"
			done
		done
	done
	printf '%s watch ends\n' "$SECONDS" >&3
}

cmd=${1:-}
[ -n "$cmd" ] || usage
shift
case $cmd in
start)
	[ "$(uname -s)" = Linux ] || die "Linux only: run it in the VM, as root"
	[ "$(id -u)" = 0 ] || die "run it as root"
	for_s=7200
	probe=/etc/hostname
	timeout=30
	every=5
	target=""
	while [ $# -gt 0 ]; do
		case $1 in
		--for) [ $# -ge 2 ] || usage; for_s=$2; shift 2 ;;
		--probe) [ $# -ge 2 ] || usage; probe=$2; shift 2 ;;
		--timeout) [ $# -ge 2 ] || usage; timeout=$2; shift 2 ;;
		--every) [ $# -ge 2 ] || usage; every=$2; shift 2 ;;
		--target-pid) [ $# -ge 2 ] || usage; target=$2; shift 2 ;;
		*) usage ;;
		esac
	done
	number "$for_s" --for
	number "$timeout" --timeout
	number "$every" --every
	[ -z "$target" ] || number "$target" --target-pid
	[ -r "$probe" ] || die "the probe $probe cannot be read"
	if [ -f "$DIR/pid" ]; then
		old=$(cat "$DIR/pid")
		if [ -n "$old" ] && kill -0 "$old" 2> /dev/null; then
			die "one already watches, pid $old; stop it first"
		fi
	fi
	mkdir -p "$DIR" || die "cannot make $DIR"
	chmod 0700 "$DIR"
	shm_dev=$(stat -c %d "$DIR") || die "cannot read $DIR's device"
	for m in / /run; do
		[ "$(stat -c %d "$m")" != "$shm_dev" ] || die "$DIR shares a device with $m, which a Guard daemon may mark"
	done
	rm -f "$DIR/stop" "$DIR/sleep" "$DIR/answer"
	mkfifo -m 0600 "$DIR/sleep" "$DIR/answer" || die "cannot make the pipes in $DIR"
	: >> "$DIR/log"
	setsid bash -c '. "$0" watch-only; watch "$@"' "$0" "$for_s" "$probe" "$timeout" "$every" "$target" < /dev/null > /dev/null 2>&1 &
	echo $! > "$DIR/pid"
	printf 'stall-breaker: watching, pid %s, log %s/log\n' "$(cat "$DIR/pid")" "$DIR"
	;;
watch-only)
	# Sourced by start's background copy, to define watch() alone.
	return 0 2> /dev/null || exit 0
	;;
stop)
	[ -d "$DIR" ] || die "nothing watches: no $DIR"
	: > "$DIR/stop"
	printf 'stall-breaker: asked to stop; its log is %s/log\n' "$DIR"
	;;
status)
	[ -f "$DIR/log" ] || die "no log at $DIR/log"
	if [ -f "$DIR/pid" ] && kill -0 "$(cat "$DIR/pid")" 2> /dev/null; then
		printf 'stall-breaker: watching, pid %s\n' "$(cat "$DIR/pid")"
	else
		printf 'stall-breaker: not watching\n'
	fi
	cat "$DIR/log"
	;;
*) usage ;;
esac
