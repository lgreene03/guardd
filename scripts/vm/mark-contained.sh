#!/bin/sh
# Leave, in a guest that scripts/vm/start-contained.sh has started, the marker
# that says it was started contained: the file /run/guard-contained (on a
# macOS guest /var/run/guard-contained), whose one line is
# "contained vm=NAME at=SECONDS". Guard's Linux checks and probes refuse to run
# in a machine that does not hold it, so a VM that was started some other way,
# or a machine that is not one of these VMs, is not touched by them. /run is
# cleared at each boot, so the marker is made again for each start, and a guest
# that has rebooted on its own is refused until this runs again.
#
# start-contained.sh runs it for each VM it starts, in the background. It waits
# for the guest to answer `tart exec`, writes the marker as root there, and
# reads the line back; it says "marked:" or "NOT MARKED:" and exits 0 or 1. It
# changes nothing on the host. Each call to the guest is waited for at most 30 s
# (MARK_EXEC_WITHIN), past which it is ended and waited for, so that none is
# left running, and counted as no answer. Run it by hand where it said NOT
# MARKED, once the guest answers.
# Usage: scripts/vm/mark-contained.sh VM
set -u
vm=${1:-}
[ -n "$vm" ] || {
	echo "usage: mark-contained.sh VM"
	exit 2
}
tries=${MARK_TRIES:-90}
pause=${MARK_PAUSE:-5}
within=${MARK_EXEC_WITHIN:-30}
b_pid=
b_out=
cleanup() {
	[ -z "$b_pid" ] || kill -9 "$b_pid" 2> /dev/null
	[ -z "$b_out" ] || rm -f "$b_out"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
# bounded SECONDS COMMAND...: the command's output, and its exit status; 124 where
# it did not end in SECONDS, when it is ended and waited for.
bounded() {
	b_secs=$1
	shift
	b_out=$(mktemp "${TMPDIR:-/tmp}/mark-contained.XXXXXX") || return 125
	"$@" > "$b_out" 2> /dev/null &
	b_pid=$!
	b_left=$((b_secs * 10))
	while kill -0 "$b_pid" 2> /dev/null; do
		if [ "$b_left" -le 0 ]; then
			kill "$b_pid" 2> /dev/null
			sleep 1
			kill -9 "$b_pid" 2> /dev/null
			wait "$b_pid" 2> /dev/null
			b_pid=
			cat "$b_out"
			rm -f "$b_out"
			b_out=
			return 124
		fi
		sleep 0.1
		b_left=$((b_left - 1))
	done
	wait "$b_pid"
	b_rc=$?
	b_pid=
	cat "$b_out"
	rm -f "$b_out"
	b_out=
	return "$b_rc"
}
i=0
until bounded "$within" tart exec "$vm" true > /dev/null; do
	i=$((i + 1))
	if [ "$i" -ge "$tries" ]; then
		echo "NOT MARKED: $vm did not answer tart exec in $tries tries (each call waited for at most $within s, and $pause s between them), so it holds no marker and the Linux checks will refuse to run in it; once it answers, run: sh scripts/vm/mark-contained.sh $vm"
		exit 1
	fi
	sleep "$pause"
done
# What the guest runs, as root: the marker made whole and moved into place, then
# read back, so that what is said here is what is there.
guest='m=/run/guard-contained; [ -d /run ] || m=/var/run/guard-contained; umask 022; printf "contained vm=%s at=%s\n" "$1" "$(date +%s)" > "$m.new" && mv -f "$m.new" "$m" && cat "$m"'
line=$(bounded "$within" tart exec "$vm" sudo -n sh -c "$guest" mark "$vm")
case $line in
"contained vm=$vm at="[0-9]*)
	echo "marked: $vm: $line"
	;;
*)
	echo "NOT MARKED: $vm answered, but the marker could not be written and read back (got \"$line\"), so the Linux checks will refuse to run in it; the guest's account needs sudo without a password, and once it has it, run: sh scripts/vm/mark-contained.sh $vm"
	exit 1
	;;
esac
