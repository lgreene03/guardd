#!/bin/sh
# The guest side of scripts/vm/peerhandle-check.sh: whether a request on a
# closed connection can pass as another's, against Guard's SSH agent proxy as
# installed, as the developer, admin, logged in at the screen, outside every
# session. A connection's end closed while guardd is asked about it leaves its
# handle to the next socket made; the proxy must then pass nothing on.
#
# Each trial is a child of peerhandle-race.pl that connects to the proxy,
# sends a request adding a stand-in key of its own, waits a time and closes
# its end; in the reuse trials it then makes sockets at once, in the control
# trials none. The keys in the agent afterwards say which requests were
# passed on; the proxy's line for each child's pid says why. Every request of
# a connection the proxy refused must be missing from the agent; that some
# reached it shows the case could reach it. What the two kinds of trial came
# to, by delay, is judged in guardd's window (judge_window, below), which
# fails on a proxy that passes such a request on.
#
# Benign: stand-in keys only, made here for the run and removed from the
# agent and by name at clean; no session; nothing downloaded.
#
# Usage: PEERHANDLE_RUN=ID sh peerhandle.sh run|clean
set -u

step="${1:?usage: peerhandle.sh run|clean}"
base=/Users/Shared/peerhandle-check
R="$base/run-${PEERHANDLE_RUN:?PEERHANDLE_RUN names the run}"
w="$R/w"
results="$base/results"
uid="$(id -u)"
here=/Users/admin/guard/scripts/vm/guest
log="$HOME/Library/Logs/guard-ssh-agent.log"
proxy_program='^/Library/Application Support/Guard/bin/guard-ssh-agent'
# Each kind at each delay, in microseconds, REPS times.
REPS=6
DELAYS="0 100 200 300 500 700 1000 1300 1600 2000 2500 3000 4000 5000"

ok() { echo "$1: ok $2" | tee -a "$results"; }
bad() { echo "$1: FAILED $2" | tee -a "$results"; }
note() { echo "$1: noted $2" | tee -a "$results"; }
check() { # NAME WHAT CONDITION...
	n="$1"
	d="$2"
	shift 2
	if "$@"; then ok "$n" "$d"; else bad "$n" "$d"; fi
}
gui() { sudo -n launchctl asuser "$uid" sudo -n -u "#$uid" "$@"; }
login_env() { gui launchctl getenv "$1" 2> /dev/null; }
tail_of() { printf '%s/%s' "$(basename "$(dirname "$1")")" "$(basename "$1")"; }
proxy_listens() {
	pp="$(pgrep -u "$uid" -f "$proxy_program" | head -n 1)"
	[ -n "$pp" ] && lsof -a -p "$pp" -U -Fn 2> /dev/null | sed -n 's/^n//p' | grep -q -F "$(tail_of "$1")"
}
# What the proxy said of pid PID's connection, by its words: guardd's own
# refusals first, said alone or after the client's close, then the proxy's
# own refusal of an answer for an end gone; each in this build's words and
# the words an earlier build used.
class_of() { # PID
	l="$(grep -E "pid $1([^0-9]|\$)" "$R/proxy-lines.txt")"
	case "$l" in
	"") echo none ;;
	*"held no socket with the connection's handle"* | *"does not hold the connection"*) echo notheld ;;
	*"while its descriptors were read"*) echo reread ;;
	*"has not seen how pid"*) echo unrecorded ;;
	*"has ended or runs another program"*) echo ended ;;
	*"before guardd's answer could be used"* | *"closed while guardd was asked"*) echo closed ;;
	*"a connection from pid $1 ended:"*) echo cut ;;
	*) echo other ;;
	esac
}
# The trials of CLASSIFIED by kind and delay: refused by guardd as holding no
# socket with the handle, refused by the proxy for an end gone, passed on to
# the agent ending with a broken pipe, and passed on at all, as the agent's
# own record says.
by_delay() { # CLASSIFIED
	awk '{k = $3 " " $4; t[k]++; if ($6 == "notheld") nh[k]++; if ($6 == "closed") cl[k]++; if ($6 == "cut" && $7 == "yes") cp[k]++; if ($7 == "yes") p[k]++}
		END {for (k in t) printf "%s notheld=%d closed=%d cut_passed=%d passed=%d of %d\n", k, nh[k] + 0, cl[k] + 0, cp[k] + 0, p[k] + 0, t[k]}' "$1" | sort -k1,1 -k2,2n
}
# Judged from BY_DELAY. guardd's window is the delays
# at which more than half the control trials were refused by guardd as
# holding no socket with the handle: their end had closed before its scan.
# There a reuse trial whose end closed before the scan has a socket made
# since holding its handle, so guardd does not refuse it. A proxy that does not
# look again passes its request on, and the answer's write meets a broken pipe
# (cut, the request in the agent); Guard's refuses it (closed).
# So in the window the reuse trials must pass on with a broken pipe no more
# requests than the control trials do, one more for each delay allowed, for
# an end that closed just after the proxy read it again; and some must be
# refused by the proxy. On the proxy that passes such a request on both lines fail.
judge_window() { # BY_DELAY
	# shellcheck disable=SC2046 # four numbers, then the window's delays.
	set -- $(awk 'function v(s) { sub(/.*=/, "", s); return s + 0 }
		$1 == "control" && v($3) * 2 > $8 { win[$2] = 1; w++; c += v($5); ds = ds " " $2 }
		$1 == "reuse" && ($2 in win) { r += v($5); k += v($4) }
		END { printf "%d %d %d %d%s\n", w, c, r, k, ds }' "$1")
	# Names of their own: `w` is the run's key folder, which the clean-up
	# after this reads: set here, it would leave the clean-up removing no key.
	jw="$1" jc="$2" jr="$3" jk="$4"
	shift 4
	check race "guardd's window was found, more than half the control trials' ends closed before its scan, at $jw delays (microseconds:${*:- none})" test "$jw" -gt 0
	check race "in it, requests passed on with a broken pipe: $jr of the reuse trials, $jc of the control trials, at most one more a delay allowed" test "$jw" -gt 0 -a "$jr" -le $((jc + jw))
	check race "in it, reuse trials the proxy refused for an end gone while guardd was asked, a socket made since having its handle: $jk" test "$jk" -gt 0
}

case "$step" in
run)
	mkdir -p "$w"
	chmod 700 "$w"
	: > "$results"
	proxy="$(login_env SSH_AUTH_SOCK)"
	echo "$proxy" > "$R/proxy-sock"
	check run "the running login's SSH_AUTH_SOCK is the proxy's: $proxy" proxy_listens "$proxy"
	# shellcheck disable=SC2086 # DELAYS is a list of numbers.
	set -- $DELAYS
	trials=$((2 * $# * REPS))
	i=1
	while [ "$i" -le "$trials" ]; do
		ssh-keygen -q -t ed25519 -N '' -C "peerhandle-$PEERHANDLE_RUN-$i" -f "$w/k$i" < /dev/null > /dev/null || { bad run "ssh-keygen could not make stand-in key $i"; exit 1; }
		i=$((i + 1))
	done
	began="$(date -u +%Y-%m-%dT%H:%M:%S)"
	# shellcheck disable=SC2086 # DELAYS is a list of numbers.
	/usr/bin/perl "$here/peerhandle-race.pl" "$proxy" "$w" "$REPS" $DELAYS > "$R/trials.txt" 2> "$R/race-err.txt" < /dev/null
	ran="$(wc -l < "$R/trials.txt" | tr -d ' ')"
	check run "the race's $trials trials ran ($ran): $(tr '\n' ' ' < "$R/race-err.txt")" test "$ran" -eq "$trials"
	sent="$(awk '$6 == 0' "$R/trials.txt" | wc -l | tr -d ' ')"
	note run "$sent of the $ran children connected and sent their request"
	sleep 2
	# The proxy's lines since the race began, the log moved aside included.
	cat "$log.0" "$log" 2> /dev/null | awk -v t="$began" '$1 >= t' > "$R/proxy-lines.txt"
	SSH_AUTH_SOCK="$proxy" ssh-add -l > "$R/listed.txt" 2>&1 < /dev/null
	: > "$R/classified.txt"
	while read -r n pid mode delay comment exit; do
		if grep -q -F " $comment (" "$R/listed.txt"; then present=yes; else present=no; fi
		echo "$n $pid $mode $delay $exit $(class_of "$pid") $present" >> "$R/classified.txt"
	done < "$R/trials.txt"
	# A connection the proxy refused, by guardd's answer or by its own
	# reading of the end, must have passed nothing on.
	leaked="$(awk '$6 != "none" && $6 != "cut" && $6 != "other" && $7 == "yes" {print $1 "(" $6 ")"}' "$R/classified.txt" | tr '\n' ' ')"
	refused="$(awk '$6 != "none" && $6 != "cut" && $6 != "other"' "$R/classified.txt" | wc -l | tr -d ' ')"
	check race "no request of the $refused connections the proxy refused reached the keys' agent: ${leaked:-none did}" test -z "$leaked"
	closed="$(awk '$6 == "closed"' "$R/classified.txt" | wc -l | tr -d ' ')"
	closed_leaked="$(awk '$6 == "closed" && $7 == "yes"' "$R/classified.txt" | wc -l | tr -d ' ')"
	note race "the proxy refused $closed connections whose end closed while guardd was asked, $closed_leaked of their requests in the agent"
	passed="$(awk '$7 == "yes"' "$R/classified.txt" | wc -l | tr -d ' ')"
	check race "the case reaches the keys' agent: $passed requests were passed on" test "$passed" -gt 0
	odd="$(awk '($6 == "none" || $6 == "cut") && $7 == "no" {print $1 "(" $6 ")"}' "$R/classified.txt" | tr '\n' ' ')"
	note race "trials with no refusal said whose request is not in the agent: ${odd:-none}"
	unnamed="$(grep -c -F "could not be named" "$R/proxy-lines.txt" || true)"
	note race "connections ended before their peer could be named, which the proxy says as pid 0: $unnamed"
	dropped="$(grep -F "were left out" "$R/proxy-lines.txt" | tr '\n' ' ')"
	note race "the proxy's lines left out by its limit: ${dropped:-none}"
	for mode in control reuse; do
		counts="$(awk -v m="$mode" '$3 == m {c[$6]++; if ($7 == "yes") p[$6]++} END {for (k in c) printf "%s=%d (%d in the agent) ", k, c[k], p[k] + 0}' "$R/classified.txt")"
		note race "$mode trials, by what the proxy said: $counts"
	done
	by_delay "$R/classified.txt" > "$R/by-delay.txt"
	judge_window "$R/by-delay.txt"
	# The race's keys taken out of the agent again.
	while read -r n pid mode delay exit class present; do
		[ "$present" = yes ] && SSH_AUTH_SOCK="$proxy" ssh-add -d "$w/k$n" > /dev/null 2>&1 < /dev/null
	done < "$R/classified.txt"
	SSH_AUTH_SOCK="$proxy" ssh-add -l > "$R/listed-after.txt" 2>&1 < /dev/null
	check race "the race's keys are out of the agent again" test "$(grep -c -F "peerhandle-$PEERHANDLE_RUN-" "$R/listed-after.txt")" -eq 0
	;;

clean)
	# The private keys, by name; the run's folder is left.
	for f in "$w"/k*; do
		[ -f "$f" ] && rm -f "$f"
	done
	;;

*)
	echo "usage: peerhandle.sh run|clean" >&2
	exit 2
	;;
esac
