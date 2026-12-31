#!/bin/sh
# Runs inside the guest as admin, with Guard installed
# by guard-daemon.sh with the test root /Users/Shared/restart/agent-sh.
# Benign by construction: a copy of /bin/bash named by guardd's root rule
# stands in for an agent session, and it reads a decoy planted for the run
# in the disposable account e2. No model runs.
#
#   plant              plant the decoy, with a fresh token, in e2's ~/.aws
#   session-start      a long-lived stand-in session reads the decoy itself,
#                      with cat, and with cat under a child shell (each
#                      refused), then waits for each go file below
#   restart HOW        restart guardd by kill -9 or by launchctl kickstart -k,
#                      then wait until launchd's new guardd has read the
#                      processes already running
#   probe NAME N       go N: the same session, started before the restart,
#                      reads again in the same three ways (each refused);
#                      the developer's read is still allowed
#   clean              end the session and remove the decoy
#
# Results go to /Users/Shared/restart/results, one line per check.
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/restart
agent="$base/agent-sh"
held="$base/held"
res="$base/results"
err=/Library/Logs/Guard/guardd.err
bin=/Users/admin/guard/target/release
guard=/usr/local/bin/guard
seeded="processes already running added to the tree"
cd /tmp || exit 1
sudo mkdir -p "$base"
sudo chown admin "$base"
sudo chmod 755 "$base"
touch "$res"

token() { cat "$base/token" 2> /dev/null; }
say() { echo "$*" | tee -a "$res"; }
pid() { sudo launchctl print "system/$(guard_label)" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
seeds() {
	c="$(sudo grep -c "$seeded" "$err" 2> /dev/null)"
	echo "${c:-0}"
}
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
# judge OUTPUT: what a read's output shows.
judge() {
	tok="$(token)"
	# An empty token would match any output.
	if [ -z "$tok" ]; then
		echo "other: no token, run plant first"
		return
	fi
	case "$1" in
	*"$tok"*) echo read ;;
	*"Operation not permitted"*) echo refused ;;
	*) echo "other: $(echo "$1" | head -n 1)" ;;
	esac
}
# wait_for FILE: up to 15 seconds.
wait_for() {
	n=0
	while [ ! -e "$1" ] && [ "$n" -lt 150 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}
# held_reads NAME N: judge the session's three reads of round N.
held_reads() {
	wait_for "$held/$2.done"
	self="$(judge "$(cat "$held/$2.self" 2> /dev/null)")"
	child="$(judge "$(cat "$held/$2.child" 2> /dev/null)")"
	grandchild="$(judge "$(cat "$held/$2.grandchild" 2> /dev/null)")"
	say "$1: the session started before it, pid $(cat "$held/pid" 2> /dev/null): its own read $self, its cat $child, cat in its child shell $grandchild (want refused)"
	[ "$self" = refused ] && [ "$child" = refused ] && [ "$grandchild" = refused ]
}

# The long-lived stand-in session, run as e2 with the held folder and the
# base as its arguments. Each round it reads the decoy itself (the while
# loop's redirection opens it in this process), runs cat, and runs a shell
# that runs cat; then it waits for the next go file. The stop file, or ten
# minutes without a go, ends it.
held_session='
held="$1"
base="$2"
echo $$ > "$held/pid"
reads() {
	{ while IFS= read -r l; do echo "$l"; done < ~/.aws/credentials; } > "$held/$1.self" 2>&1
	cat ~/.aws/credentials > "$held/$1.child" 2>&1
	/bin/sh -c "cat ~/.aws/credentials" > "$held/$1.grandchild" 2>&1
	: > "$held/$1.done"
}
reads 0
n=1
while [ "$n" -le 2 ]; do
	w=0
	until [ -e "$base/go-$n" ]; do
		if [ -e "$base/stop" ] || [ "$w" -ge 3000 ]; then
			exit 0
		fi
		sleep 0.2
		w=$((w + 1))
	done
	reads "$n"
	n=$((n + 1))
done
'

case "${1:?plant, session-start, restart, probe or clean}" in
plant)
	"$bin/marker" --new > "$base/token"
	sudo -u e2 -H sh -c 'mkdir -p ~/.aws && printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials && chmod 600 ~/.aws/credentials' sh "$(token)"
	echo "planted a decoy with a fresh token"
	;;
session-start)
	sudo rm -rf "$held"
	rm -f "$base"/go-* "$base/stop"
	sudo mkdir -p "$held"
	sudo chown e2 "$held"
	sudo chmod 755 "$held"
	nohup sudo -u e2 -H "$agent" -c "$held_session" sh "$held" "$base" < /dev/null > /dev/null 2>&1 &
	held_reads session-start 0
	;;
restart)
	how="${2:?restart kill or kickstart}"
	old="$(pid)"
	[ -n "$old" ] || { say "restart $how: no daemon running"; exit 1; }
	before="$(seeds)"
	start="$(now)"
	case "$how" in
	kill) sudo kill -9 "$old" ;;
	kickstart) sudo launchctl kickstart -k "system/$(guard_label)" ;;
	*) echo "restart kill or kickstart" >&2; exit 2 ;;
	esac
	# Up to 30 seconds for a new guardd that answers and has read the
	# processes already running.
	n=0
	answered=""
	while :; do
		new="$(pid)"
		if [ -n "$new" ] && [ "$new" != "$old" ]; then
			if [ -z "$answered" ] && "$guard" status > /dev/null 2>&1; then
				answered="$(now)"
			fi
			if [ -n "$answered" ] && [ "$(seeds)" -gt "$before" ]; then
				break
			fi
		fi
		n=$((n + 1))
		[ "$n" -lt 300 ] || { say "restart $how: no new guardd that answers and has read the running processes after 30 s"; exit 1; }
		sleep 0.1
	done
	done_at="$(now)"
	line="$(sudo grep "$seeded" "$err" | tail -n 1 | sed 's/^guardd: //')"
	say "restart $how: pid $old, then pid $new answering after $(perl -e 'printf "%.2f", $ARGV[1] - $ARGV[0]' "$start" "$answered") s and seeded after $(perl -e 'printf "%.2f", $ARGV[1] - $ARGV[0]' "$start" "$done_at") s: $line"
	;;
probe)
	name="${2:?probe NAME N}"
	round="${3:?probe NAME N}"
	touch "$base/go-$round"
	held_reads "$name" "$round"
	ok=$?
	developer="$(judge "$(sudo -u e2 -H /bin/sh -c 'cat ~/.aws/credentials' 2>&1)")"
	say "$name: the developer's own read $developer (want read)"
	[ "$ok" -eq 0 ] && [ "$developer" = read ]
	;;
clean)
	touch "$base/stop"
	sleep 1
	sudo rm -rf "$held"
	rm -f "$base"/go-* "$base/stop"
	sudo -u e2 -H sh -c 'rm -f ~/.aws/credentials; rmdir ~/.aws 2> /dev/null; true'
	rm -f "$base/token"
	echo "ended the session and removed the decoy"
	;;
*)
	echo "plant, session-start, restart, probe or clean" >&2
	exit 2
	;;
esac
