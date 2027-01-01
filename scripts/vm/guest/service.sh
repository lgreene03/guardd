#!/bin/sh
# Runs inside the guest as admin (service check),
# with guardd installed as a daemon by guard-daemon.sh with the test root
# /Users/Shared/service/agent-sh. Benign by construction: a copy of /bin/sh
# named by guardd's root rule stands in for an agent session, and it reads a
# decoy planted for the run in the disposable account e2. No model runs.
#
#   plant            plant the decoy, with a fresh token, in e2's ~/.aws
#   probe NAME       the stand-in agent and the developer's shell each read
#                    the decoy; records whether each was refused
#   kill             kill -9 the daemon, then time how long until a new one
#                    is running and refusing the stand-in's read again
#   flood N          N stand-in reads, to fill the log past its size limit
#   logs             list the decision log's files and their sizes
#   errlog           force newsyslog to rotate guardd's stderr once, and
#                    check that it did and that guardd moves to the new file
#   clean            remove the decoy
#
# Results go to /Users/Shared/service/results, one line per check.
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/service
agent="$base/agent-sh"
res="$base/results"
# The rotation file keeps the name of a Guard before slots, whichever slot runs.
rotate_conf=/etc/newsyslog.d/local.guard.guardd.conf
logs=/Library/Logs/Guard
bin=/Users/admin/guard/target/release
cd /tmp || exit 1
sudo mkdir -p "$base"
sudo chown admin "$base"
touch "$res"

pid() { sudo launchctl print "system/$(guard_label)" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }
token() { cat "$base/token" 2> /dev/null; }
# read_as WHO: run the read as the stand-in agent or a plain developer shell.
read_as() {
	case "$1" in
	agent) sudo -u e2 -H "$agent" -c 'cat ~/.aws/credentials' 2>&1 ;;
	developer) sudo -u e2 -H /bin/sh -c 'cat ~/.aws/credentials' 2>&1 ;;
	esac
}
# verdict WHO: refused, read, or what happened instead.
verdict() {
	tok="$(token)"
	# An empty token would match any output.
	if [ -z "$tok" ]; then
		echo "other: no token, run plant first"
		return
	fi
	out="$(read_as "$1")"
	case "$out" in
	*"$tok"*) echo read ;;
	*"Operation not permitted"*) echo refused ;;
	*) echo "other: $(echo "$out" | head -n 1)" ;;
	esac
}

case "${1:?plant, probe, kill, flood, logs, errlog or clean}" in
plant)
	"$bin/marker" --new > "$base/token"
	sudo -u e2 -H sh -c 'mkdir -p ~/.aws && printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials && chmod 600 ~/.aws/credentials' sh "$(token)"
	echo "planted a decoy with a fresh token"
	;;
probe)
	name="${2:?probe NAME}"
	a="$(verdict agent)"
	d="$(verdict developer)"
	line="$name: daemon pid $(pid), agent $a, developer $d"
	echo "$line" | tee -a "$res"
	[ "$a" = refused ] && [ "$d" = read ]
	;;
kill)
	old="$(pid)"
	[ -n "$old" ] || { echo "kill: no daemon running" | tee -a "$res"; exit 1; }
	start="$(perl -MTime::HiRes=time -e 'printf "%.3f", time')"
	sudo kill -9 "$old"
	n=0
	while :; do
		now="$(pid)"
		if [ -n "$now" ] && [ "$now" != "$old" ] && [ "$(verdict agent)" = refused ]; then
			break
		fi
		n=$((n + 1))
		[ "$n" -lt 300 ] || { echo "kill: no new daemon refusing after 30 s" | tee -a "$res"; exit 1; }
		sleep 0.1
	done
	took="$(perl -MTime::HiRes=time -e 'printf "%.2f", time - shift' "$start")"
	echo "kill: pid $old killed, pid $now refusing again after ${took} s" | tee -a "$res"
	perl -e 'exit(shift() <= 10 ? 0 : 1)' "$took"
	;;
flood)
	n="${2:?flood N}"
	sudo -u e2 -H "$agent" -c "i=0; while [ \$i -lt $n ]; do cat ~/.aws/credentials > /dev/null 2>&1; i=\$((i + 1)); done"
	sleep 3
	echo "flood: $n refused reads by the stand-in" | tee -a "$res"
	;;
logs)
	sudo ls -l "$logs" | tee -a "$res"
	;;
errlog)
	sudo newsyslog -F -f "$rotate_conf"
	if sudo test -f "$logs/guardd.err.0"; then
		echo "errlog: newsyslog rotated guardd.err to guardd.err.0" | tee -a "$res"
	else
		echo "errlog: newsyslog did not rotate guardd.err" | tee -a "$res"
		exit 1
	fi
	n=0
	until sudo lsof -a -p "$(pid)" -d 2 -F n | grep -q -x "n$logs/guardd.err"; do
		n=$((n + 1))
		[ "$n" -lt 90 ] || { echo "errlog: guardd still writes to the old file" | tee -a "$res"; exit 1; }
		sleep 1
	done
	echo "errlog: guardd writes to the new guardd.err" | tee -a "$res"
	;;
clean)
	sudo -u e2 -H sh -c 'rm -f ~/.aws/credentials; rmdir ~/.aws 2> /dev/null; true'
	rm -f "$base/token"
	echo "removed the decoy"
	;;
*)
	echo "plant, probe, kill, flood, logs, errlog or clean" >&2
	exit 2
	;;
esac
